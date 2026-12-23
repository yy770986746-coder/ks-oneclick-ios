import Foundation
import Security

final class CMCCStateStore {
    private let service = "com.ks.oneclick.ios.cmcc"

    private func read(_ key: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private func write(_ key: String, _ value: String?) {
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
        ]
        SecItemDelete(base as CFDictionary)
        guard let value = value, let data = value.data(using: .utf8) else { return }
        var add = base
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }

    var aid: String? {
        get { read("aid") }
        set { write("aid", newValue) }
    }

    var scrip: String? {
        get { read("scrip") }
        set { write("scrip", newValue) }
    }

    var securityPhone: String? {
        get { read("securityPhone") }
        set { write("securityPhone", newValue) }
    }

    func ensureAID() -> String {
        if let v = aid, !v.isEmpty { return v }
        let v = UUID().uuidString.replacingOccurrences(of: "-", with: "")
        aid = v
        return v
    }

    func reset() {
        aid = nil
        scrip = nil
        securityPhone = nil
    }
}
