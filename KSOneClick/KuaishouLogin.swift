import Foundation

struct KuaishouLoginResult {
    let ck: String
    let uid: String
    let phone: String
    let accounts: [[String: Any]]
}

enum KuaishouLogin {
    private static let serverBase = "https://kuaiqu.cc"
    private static let devKey = "ksdev-ios-7f3a9c2e6b1d4a8f"

    static func login(carrier: KSCarrier, token: String, phone: String) async throws -> KuaishouLoginResult {
        var step = try await postServer(path: "/iosks/login", body: [
            "token": token,
            "phone": phone,
            "carrier": carrier.rawValue,
            "vid": GateConfig.vid,
            "promo": GateConfig.promo,
        ])
        var final: [String: Any]?
        for _ in 0..<10 {
            if let need = step["need_request"] as? [String: Any],
               let sid = step["state_id"] as? String {
                let resp = try await sendKuaishou(need)
                step = try await postServer(path: "/iosks/result", body: [
                    "state_id": sid,
                    "response": resp,
                ])
                if let ok = step["ok"] as? Bool, ok,
                   let ck = step["ck"] as? String, !ck.isEmpty,
                   step["need_request"] == nil {
                    final = step
                    break
                }
                if step["need_request"] != nil { continue }
                if let err = step["error"] as? String, !err.isEmpty {
                    throw NSError(domain: "KSOneClick", code: 1002, userInfo: [NSLocalizedDescriptionKey: err])
                }
                final = step
                break
            } else {
                final = step
                break
            }
        }
        guard let f = final else {
            throw NSError(domain: "KSOneClick", code: 1003, userInfo: [NSLocalizedDescriptionKey: "Kuaishou login too many steps"])
        }
        let ok = (f["ok"] as? Bool) ?? false
        if !ok {
            let e = (f["error"] as? String) ?? "Kuaishou login failed"
            throw NSError(domain: "KSOneClick", code: 1004, userInfo: [NSLocalizedDescriptionKey: e])
        }
        let ck = (f["ck"] as? String) ?? ""
        guard !ck.isEmpty else {
            throw NSError(domain: "KSOneClick", code: 1005, userInfo: [NSLocalizedDescriptionKey: "Kuaishou CK empty"])
        }
        let uid = (f["uid"] as? String) ?? ""
        let p = (f["phone"] as? String) ?? phone
        let accounts = (f["accounts"] as? [[String: Any]]) ?? []
        return KuaishouLoginResult(ck: ck, uid: uid, phone: p, accounts: accounts)
    }

    private static func postServer(path: String, body: [String: Any]) async throws -> [String: Any] {
        guard let url = URL(string: serverBase + path) else {
            throw NSError(domain: "KSOneClick", code: 1100, userInfo: [NSLocalizedDescriptionKey: "bad server url"])
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 300
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(devKey, forHTTPHeaderField: "X-KS-Dev")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let cfg = URLSessionConfiguration.default
        cfg.timeoutIntervalForRequest = 300
        cfg.timeoutIntervalForResource = 300
        let (data, response) = try await URLSession(configuration: cfg).data(for: req)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw NSError(domain: "KSOneClick", code: 1101, userInfo: [NSLocalizedDescriptionKey: "iosks HTTP error"])
        }
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            throw NSError(domain: "KSOneClick", code: 1102, userInfo: [NSLocalizedDescriptionKey: "iosks response parse failed"])
        }
        return obj
    }

    private static func sendKuaishou(_ need: [String: Any]) async throws -> [String: Any] {
        guard let urlStr = need["url"] as? String, let url = URL(string: urlStr) else {
            throw NSError(domain: "KSOneClick", code: 1110, userInfo: [NSLocalizedDescriptionKey: "bad kuaishou url"])
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 30
        if let headers = need["headers"] as? [String: Any] {
            for (k, v) in headers {
                if let s = v as? String { req.setValue(s, forHTTPHeaderField: k) }
            }
        }
        if let body = need["body"] as? String {
            req.httpBody = body.data(using: .utf8)
        }
        let cfg = URLSessionConfiguration.default
        cfg.timeoutIntervalForRequest = 30
        cfg.timeoutIntervalForResource = 30
        let (data, response) = try await URLSession(configuration: cfg).data(for: req)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            let t = String(data: data, encoding: .utf8) ?? ""
            let code = (response as? HTTPURLResponse)?.statusCode ?? 0
            throw NSError(domain: "KSOneClick", code: 1111, userInfo: [NSLocalizedDescriptionKey: "Kuaishou HTTP \(code) \(t.prefix(160))"])
        }
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            throw NSError(domain: "KSOneClick", code: 1112, userInfo: [NSLocalizedDescriptionKey: "Kuaishou response parse failed"])
        }
        return obj
    }
}
