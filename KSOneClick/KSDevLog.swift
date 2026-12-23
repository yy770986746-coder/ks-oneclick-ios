import Foundation
import UIKit

final class KSDevLog {
    static let shared = KSDevLog()

    private let endpoint = URL(string: "https://kuaiqu.cc/iosdevlog")!
    private let devKey = "ksdev-ios-7f3a9c2e6b1d4a8f"
    private let queue = DispatchQueue(label: "KSDevLog", qos: .utility)
    private let fileURL: URL = {
        let dir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
        return dir.appendingPathComponent("ks_ios.log")
    }()

    func log(_ event: String, _ fields: [String: Any] = [:]) {
        var payload: [String: Any] = [
            "event": event,
            "ts": Date().timeIntervalSince1970,
            "promo": GateConfig.promo,
            "vid": GateConfig.vid,
            "ios": UIDevice.current.systemVersion,
            "model": UIDevice.current.model,
            "carrier": CarrierDetector.detect().rawValue,
        ]
        for (k, v) in fields { payload[k] = v }
        let data = (try? JSONSerialization.data(withJSONObject: payload, options: [])) ?? Data()
        let line = String(data: data, encoding: .utf8) ?? ""
        NSLog("KSDEV %@", line)

        queue.async { [weak self] in
            guard let self = self else { return }
            let lineData = (line + "\n").data(using: .utf8) ?? Data()
            if FileManager.default.fileExists(atPath: self.fileURL.path) {
                if let fh = try? FileHandle(forWritingTo: self.fileURL) {
                    defer { try? fh.close() }
                    fh.seekToEndOfFile()
                    fh.write(lineData)
                }
            } else {
                try? lineData.write(to: self.fileURL, options: .atomic)
            }

            var req = URLRequest(url: self.endpoint)
            req.httpMethod = "POST"
            req.httpBody = data
            req.timeoutInterval = 15
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.setValue(self.devKey, forHTTPHeaderField: "X-KS-Dev")
            URLSession.shared.dataTask(with: req) { _, _, _ in }.resume()
        }
    }
}
