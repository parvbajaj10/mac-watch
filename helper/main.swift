// Mac Watch: the small companion app. Three jobs, for this Mac only:
//  1. shows a notification when Mac watch finds something
//  2. writes this Mac's city (rounded to about 1 km) to one local file, so the home dot follows you. Apple turns the position into the city's name
//  3. reads which apps you allowed to use the camera, files and so on. Needs Full Disk Access. It only reads those two lists
import AppKit
import CoreLocation
import SQLite3
import UserNotifications

let page = URL(string: "http://127.0.0.1:8787/")!

final class Companion: NSObject, NSApplicationDelegate, CLLocationManagerDelegate, UNUserNotificationCenterDelegate {
    let manager = CLLocationManager(), geocoder = CLGeocoder(), center = UNUserNotificationCenter.current()
    var last: CLLocation?, misses = 0
    let folder = Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("data")

    func applicationDidFinishLaunching(_ n: Notification) {
        center.delegate = self
        center.setNotificationCategories([UNNotificationCategory(identifier: "finding", actions: [UNNotificationAction(identifier: "open", title: "See what to do", options: [.foreground])], intentIdentifiers: [])])
        center.requestAuthorization(options: [.alert, .sound]) { ok, e in NSLog("notifications allowed: %@ %@", ok ? "yes" : "no", e?.localizedDescription ?? "") }
        manager.delegate = self
        manager.desiredAccuracy = kCLLocationAccuracyKilometer
        manager.requestWhenInUseAuthorization()
        Timer.scheduledTimer(withTimeInterval: 600, repeats: true) { _ in self.ask() }
        permissions(); Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { _ in self.permissions() }
        Timer.scheduledTimer(withTimeInterval: 4, repeats: true) { _ in self.collect() }
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { _ in
            DispatchQueue.main.asyncAfter(deadline: .now() + 15) { self.ask() }      // give Wi-Fi a moment
        }
    }

    // MARK: permissions
    /// Both of macOS's permission lists, or null for one that cannot be read. Only who was allowed what, and since when.
    func permissions() {
        let user = FileManager.default.homeDirectoryForCurrentUser.path
        let records: [Any] = [user, ""].map { root -> Any in
            var db: OpaquePointer?, q: OpaquePointer?, rows: [[Any]] = []
            defer { sqlite3_finalize(q); sqlite3_close(db) }
            guard sqlite3_open_v2(root + "/Library/Application Support/com.apple.TCC/TCC.db", &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK else { return NSNull() }
            sqlite3_busy_timeout(db, 2000)
            guard sqlite3_prepare_v2(db, "SELECT service, client, last_modified FROM access WHERE auth_value IN (2,3)", -1, &q, nil) == SQLITE_OK else { return NSNull() }
            var step = sqlite3_step(q)
            while step == SQLITE_ROW {
                if let s = sqlite3_column_text(q, 0), let c = sqlite3_column_text(q, 1) { rows.append([String(cString: s), String(cString: c), sqlite3_column_int64(q, 2)]) }
                step = sqlite3_step(q)
            }
            return step == SQLITE_DONE ? rows : NSNull()
        }
        let file = folder.appendingPathComponent("permissions.json")
        guard let d = try? JSONSerialization.data(withJSONObject: ["at": Date().timeIntervalSince1970, "records": records] as [String: Any]) else { return }
        if (try? d.write(to: file, options: .atomic)) != nil { try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path) }
    }
    func applicationShouldHandleReopen(_ s: NSApplication, hasVisibleWindows: Bool) -> Bool { NSWorkspace.shared.open(page); return false }

    // MARK: notifications
    func collect() {
        center.getNotificationSettings { s in
            var r = URLRequest(url: page.appendingPathComponent("api/notify"), timeoutInterval: 3)
            r.httpMethod = "POST"; r.setValue("1", forHTTPHeaderField: "X-Mac-Watch"); r.setValue("http://127.0.0.1:8787", forHTTPHeaderField: "Origin")
            r.httpBody = try? JSONSerialization.data(withJSONObject: ["allowed": s.authorizationStatus == .authorized])
            URLSession.shared.dataTask(with: r) { d, _, e in
                if e != nil { DispatchQueue.main.async { self.misses += 1; if self.misses > 15 { NSApp.terminate(nil) } }; return }   // Mac watch was stopped
                DispatchQueue.main.async { self.misses = 0 }
                guard let d, let list = try? JSONSerialization.jsonObject(with: d) as? [[String: Any]] else { return }
                for m in list {
                    let c = UNMutableNotificationContent()
                    c.title = m["title"] as? String ?? "Mac watch"; c.body = m["body"] as? String ?? ""; c.categoryIdentifier = "finding"
                    if m["urgent"] as? Bool == true { c.sound = .default }
                    self.center.add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil)) { e in if let e { NSLog("notification failed: %@", e.localizedDescription) } }
                }
            }.resume()
        }
    }
    func userNotificationCenter(_ c: UNUserNotificationCenter, willPresent n: UNNotification, withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void) { done([.banner, .list, .sound]) }
    func userNotificationCenter(_ c: UNUserNotificationCenter, didReceive r: UNNotificationResponse, withCompletionHandler done: @escaping () -> Void) {
        if r.actionIdentifier != UNNotificationDismissActionIdentifier { NSWorkspace.shared.open(URL(string: "http://127.0.0.1:8787/#review")!) }
        done()
    }

    // MARK: location
    func ask() { if manager.authorizationStatus == .authorizedAlways { manager.requestLocation() } }
    func locationManagerDidChangeAuthorization(_ m: CLLocationManager) { ask() }
    func locationManager(_ m: CLLocationManager, didFailWithError e: Error) { NSLog("location: %@", e.localizedDescription) }
    func locationManager(_ m: CLLocationManager, didUpdateLocations l: [CLLocation]) {
        guard let here = l.last, here.horizontalAccuracy >= 0, here.horizontalAccuracy < 20_000 else { return }
        if let last, last.distance(from: here) < 1500 { return }
        geocoder.reverseGeocodeLocation(here) { places, _ in
            let p = places?.first
            guard let name = p?.locality ?? p?.subAdministrativeArea ?? p?.administrativeArea else { return }
            let r = { (x: Double) in (x * 100).rounded() / 100 }, file = self.folder.appendingPathComponent("location.json")
            guard let d = try? JSONSerialization.data(withJSONObject: ["lat": r(here.coordinate.latitude), "lon": r(here.coordinate.longitude), "label": name] as [String: Any]) else { return }
            if (try? d.write(to: file, options: .atomic)) != nil {
                try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path); self.last = here
            }
        }
    }
}
let app = NSApplication.shared, companion = Companion()
app.delegate = companion; app.setActivationPolicy(.accessory); app.run()
