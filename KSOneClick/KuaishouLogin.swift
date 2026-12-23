import Foundation

enum KuaishouLogin {
    static func login(carrier: KSCarrier, token: String, phone: String) async throws -> String {
        // TODO: integrate the existing Python refs (hcl.f1/ks_login/kaw/kas)
        // or the Swift port, then report the result to kuaiqu.cc.
        throw NSError(
            domain: "KSOneClick",
            code: 1001,
            userInfo: [NSLocalizedDescriptionKey: "Kuaishou Python refs 待接入 (\(carrier.rawValue))"]
        )
    }
}
