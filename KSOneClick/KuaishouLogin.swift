import Foundation

struct KuaishouLoginResult {
    let ck: String
    let uid: String
    let phone: String
    let accounts: [[String: Any]]
}

enum KuaishouLogin {
    static func login(carrier: KSCarrier, token: String, phone: String) async throws -> KuaishouLoginResult {
        let url = URL(string: "https://kuaiqu.cc/iosks/login")!
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 300
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("ksdev-ios-7f3a9c2e6b1d4a8f", forHTTPHeaderField: "X-KS-Dev")
        let body: [String: Any] = [
            "token": token,
            "phone": phone,
            "carrier": carrier.rawValue,
            "vid": GateConfig.vid,
            "promo": GateConfig.promo,
        ]
        req.httpBody = try JSONSerialization.data(withJSONObject: body)

        let cfg = URLSessionConfiguration.default
        cfg.timeoutIntervalForRequest = 300
        cfg.timeoutIntervalForResource = 300
        let session = URLSession(configuration: cfg)
        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw NSError(domain: "KSOneClick", code: 1001, userInfo: [NSLocalizedDescriptionKey: "iosks HTTP error"])
        }
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        let ok = (obj["ok"] as? Bool) ?? false
        if !ok {
            let e = (obj["error"] as? String) ?? "Kuaishou login failed"
            throw NSError(domain: "KSOneClick", code: 1002, userInfo: [NSLocalizedDescriptionKey: e])
        }
        let ck = (obj["ck"] as? String) ?? ""
        let uid = (obj["uid"] as? String) ?? ""
        let p = (obj["phone"] as? String) ?? phone
        guard !ck.isEmpty else {
            throw NSError(domain: "KSOneClick", code: 1003, userInfo: [NSLocalizedDescriptionKey: "Kuaishou CK empty"])
        }
        let accounts = (obj["accounts"] as? [[String: Any]]) ?? []
        return KuaishouLoginResult(ck: ck, uid: uid, phone: p, accounts: accounts)
    }
}
