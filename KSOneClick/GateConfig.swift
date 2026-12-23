import UIKit

enum GateConfig {
    static var promo: String {
        let v = Bundle.main.object(forInfoDictionaryKey: "KSPromo") as? String ?? ""
        return v.isEmpty ? "j8me6xss" : v
    }

    static var gateBaseURL: String { "https://kuaiqu.cc" }

    static var vid: String {
        if let v = UserDefaults.standard.string(forKey: "ks_vid"), !v.isEmpty {
            return v
        }
        let v = UIDevice.current.identifierForVendor?.uuidString ?? UUID().uuidString
        UserDefaults.standard.set(v, forKey: "ks_vid")
        return v
    }

    static var gateURL: URL {
        let escaped = vid.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? vid
        return URL(string: "\(gateBaseURL)/g/\(promo)?vid=\(escaped)&platform=ios")!
    }
}
