import Foundation
import Security
import CryptoKit

struct CarrierAuthResult {
    let token: String
    let phone: String
}

enum KSHex {
    static func encode(_ data: Data, uppercase: Bool = true) -> String {
        let fmt = uppercase ? "%02X" : "%02x"
        return data.map { String(format: fmt, $0) }.joined()
    }

    static func decode(_ s: String) -> Data? {
        let hex = s.trimmingCharacters(in: .whitespacesAndNewlines)
        guard hex.count % 2 == 0 else { return nil }
        var data = Data(capacity: hex.count / 2)
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            guard let v = UInt8(hex[idx..<next], radix: 16) else { return nil }
            data.append(v)
            idx = next
        }
        return data
    }
}

enum KSCrypto {
    static func rsaPKCS1Encrypt(_ data: Data, pkcs1Base64: String) throws -> Data {
        guard let keyData = Data(base64Encoded: pkcs1Base64) else {
            throw NSError(domain: "KS", code: 1, userInfo: [NSLocalizedDescriptionKey: "rsa key base64"])
        }
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 1024,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(keyData as CFData, attrs as CFDictionary, &error) else {
            throw NSError(domain: "KS", code: 2, userInfo: [NSLocalizedDescriptionKey: "rsa public key"])
        }
        guard let cipher = SecKeyCreateEncryptedData(
            key, .rsaEncryptionPKCS1, data as CFData, &error
        ) as Data? else {
            throw NSError(domain: "KS", code: 3, userInfo: [NSLocalizedDescriptionKey: "rsa encrypt"])
        }
        return cipher
    }

    static func aesCBC(_ encrypt: Bool, data: Data, key: Data, iv: Data) throws -> Data {
        var out = Data(count: data.count + kCCBlockSizeAES128)
        var outLen = 0
        let status = out.withUnsafeMutableBytes { (outPtr: UnsafeMutableRawBufferPointer) -> CCCryptorStatus in
            data.withUnsafeBytes { (inPtr: UnsafeRawBufferPointer) -> CCCryptorStatus in
                key.withUnsafeBytes { (keyPtr: UnsafeRawBufferPointer) -> CCCryptorStatus in
                    iv.withUnsafeBytes { (ivPtr: UnsafeRawBufferPointer) -> CCCryptorStatus in
                        CCCrypt(
                            CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyPtr.baseAddress,
                            key.count,
                            ivPtr.baseAddress,
                            inPtr.baseAddress,
                            data.count,
                            outPtr.baseAddress,
                            outPtr.count,
                            &outLen
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else {
            throw NSError(domain: "KS", code: 4, userInfo: [NSLocalizedDescriptionKey: "aes status \(status)"])
        }
        return Data(out.prefix(outLen))
    }

    static func aesECBDecryptBlock(data: Data, key: Data) throws -> Data {
        var out = Data(count: kCCBlockSizeAES128)
        var outLen = 0
        let status = out.withUnsafeMutableBytes { (outPtr: UnsafeMutableRawBufferPointer) -> CCCryptorStatus in
            data.withUnsafeBytes { (inPtr: UnsafeRawBufferPointer) -> CCCryptorStatus in
                key.withUnsafeBytes { (keyPtr: UnsafeRawBufferPointer) -> CCCryptorStatus in
                    CCCrypt(
                        CCOperation(kCCDecrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode),
                        keyPtr.baseAddress,
                        key.count,
                        nil,
                        inPtr.baseAddress,
                        min(data.count, 16),
                        outPtr.baseAddress,
                        outPtr.count,
                        &outLen
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw NSError(domain: "KS", code: 5, userInfo: [NSLocalizedDescriptionKey: "aes ecb status \(status)"])
        }
        return Data(out.prefix(outLen))
    }

    static func md5Hex(_ s: String, uppercase: Bool = true) -> String {
        let digest = Insecure.MD5.hash(data: Data(s.utf8))
        return digest.map { String(format: uppercase ? "%02X" : "%02x", $0) }.joined()
    }

    static func sha256Hex(_ s: String, uppercase: Bool = false) -> String {
        let digest = SHA256.hash(data: Data(s.utf8))
        return digest.map { String(format: uppercase ? "%02X" : "%02x", $0) }.joined()
    }

    static func hmacSHA1Hex(key: String, data: String, uppercase: Bool = true) -> String {
        let k = Array(key.utf8)
        let d = Array(data.utf8)
        var out = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        k.withUnsafeBytes { kp in
            d.withUnsafeBytes { dp in
                CCHmac(
                    CCHmacAlgorithm(kCCHmacAlgSHA1),
                    kp.baseAddress,
                    k.count,
                    dp.baseAddress,
                    d.count,
                    &out
                )
            }
        }
        return KSHex.encode(Data(out), uppercase: uppercase)
    }

    static func randomBytes(_ count: Int) -> Data {
        var data = Data(count: count)
        _ = data.withUnsafeMutableBytes { ptr in
            SecRandomCopyBytes(kSecRandomDefault, count, ptr.baseAddress!)
        }
        return data
    }

    static func randomHex(_ bytes: Int) -> String {
        return KSHex.encode(randomBytes(bytes), uppercase: false)
    }

    static func randomDigits(_ n: Int) -> String {
        let chars = Array("0123456789")
        return String((0..<n).map { _ in chars[Int.random(in: 0..<chars.count)] })
    }

    static func randomAlnum(_ n: Int) -> String {
        let chars = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        return String((0..<n).map { _ in chars[Int.random(in: 0..<chars.count)] })
    }

    static func jsonpObject(_ text: String) -> [String: Any]? {
        var s = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("{") {
            return (try? JSONSerialization.jsonObject(with: Data(s.utf8))) as? [String: Any]
        }
        if let l = s.firstIndex(of: "("), let r = s.lastIndex(of: ")"), l < r {
            s = String(s[s.index(after: l)..<r]).trimmingCharacters(in: .whitespacesAndNewlines)
            return (try? JSONSerialization.jsonObject(with: Data(s.utf8))) as? [String: Any]
        }
        return nil
    }

    static func intString(_ any: Any?) -> String {
        if let s = any as? String { return s }
        if let n = any as? NSNumber { return n.stringValue }
        return ""
    }

    /// RFC 3986 unreserved-only query encoding. URLComponents leaves "+" unescaped,
    /// which the server parses as a space in base64 values and breaks signatures.
    static func queryEncode(_ s: String) -> String {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
    }

    static func queryString(_ items: [(String, String)]) -> String {
        return items.map { "\(queryEncode($0.0))=\(queryEncode($0.1))" }.joined(separator: "&")
    }
}
