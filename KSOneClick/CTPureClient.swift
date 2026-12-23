import Foundation

final class CTPureClient {
    private static let appId = "8138112507"
    private static let appSecret = "CCZPHDutUlf9xK33WwLytaEaXvEWrq65"
    private static let package = "com.smile.gifmaker"
    private static let certMD5 = "0F938C4F0995A83C9BF31F0C64322589"
    private static let clientType = "30020"
    private static let v3Format = "json"
    private static let v3Version = "3.0"
    private static let v11Format = "jsonp"
    private static let v11Version = "1.1"
    private static let rsaPKCS1 = "MIGJAoGBALmx7TuaQ3vWqxIkeNnZnT5n7guUu9/azPsx3fxUBrcSYA68ju9mneFsDGJwvvbjKVyaKxM+1lCFP/0L7bkAQurL0830mbMqnChVNSgm/EbgGjJPj36AZWXqzrOjVvI2gdTNN+SZF+YL0wLnce8bwbAo/nG1x2m0WMAhyAhHugBZAgMBAAE="
    private static let defaultPipl = "240e:55d:880:177a:309d:8593:bb25:ed29,240e:45c:c30:4b28:74cc:e284:38e3:add,10.82.170.110"
    private static let ua = "Mozilla/5.0 (Linux; Android 13; Pixel 6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36"
    private static let ivZero = Data("0000000000000000".utf8)
    private static let ivNull = Data(repeating: 0, count: 16)

    func requestAccessCode() async throws -> CarrierAuthResult {
        do {
            return try await requestV3()
        } catch {
            return try await requestV11()
        }
    }

    private func requestV3() async throws -> CarrierAuthResult {
        let aesKey = KSCrypto.randomDigits(6) + KSCrypto.randomAlnum(10)
        let ts = "\(Int(Date().timeIntervalSince1970 * 1000))"
        let ip = DeviceNetwork.cellularIPList()
        let pipl = ip.isEmpty ? Self.defaultPipl : ip
        let model = "MI 9"
        let system = "Xiaomi-MI 9-A:11"
        let sdkVer = "SDK-API-v4.0.0"
        let plain = "model=\(model)&system=\(system)&version=\(sdkVer)&isSdkLogin=1&networkType=4G&onlineType=12&timeStamp=\(ts)&bt=tyx&authType=2&rl=00000&pipl=\(pipl)&operatorType=46011"
        let key = Data(aesKey.utf8)
        let pkHex = KSHex.encode(try KSCrypto.rsaPKCS1Encrypt(Data(aesKey.utf8), pkcs1Base64: Self.rsaPKCS1))
        let ps = KSHex.encode(try KSCrypto.aesCBC(true, data: Data(plain.utf8), key: key, iv: Self.ivZero))
        let hmacKey = KSCrypto.md5Hex(Self.appSecret + ts + Self.package + Self.certMD5, uppercase: true)
        let signData = Self.appId + Self.clientType + Self.v3Format + pkHex + ps + ts + Self.v3Version
        let sign = KSCrypto.hmacSHA1Hex(key: hmacKey, data: signData, uppercase: true)
        var comps = URLComponents(string: "https://id6.me/auth/presdk.do")!
        comps.queryItems = [
            URLQueryItem(name: "appId", value: Self.appId),
            URLQueryItem(name: "clientType", value: Self.clientType),
            URLQueryItem(name: "timeStamp", value: ts),
            URLQueryItem(name: "pk", value: pkHex),
            URLQueryItem(name: "ps", value: ps),
            URLQueryItem(name: "format", value: Self.v3Format),
            URLQueryItem(name: "version", value: Self.v3Version),
            URLQueryItem(name: "sign", value: sign),
        ]
        guard let url = comps.url else {
            throw NSError(domain: "CT", code: 1, userInfo: [NSLocalizedDescriptionKey: "bad presdk url"])
        }
        let obj = try await Self.getJSON(url)
        let dataHex = try Self.parseID6(obj)
        guard let raw = KSHex.decode(dataHex), let inner = Self.decryptData(key: key, raw: raw) else {
            throw NSError(domain: "CT", code: 2, userInfo: [NSLocalizedDescriptionKey: "decrypt data failed"])
        }
        return try Self.parseAccess(inner)
    }

    private func requestV11() async throws -> CarrierAuthResult {
        let aesKey = KSCrypto.randomDigits(6) + KSCrypto.randomAlnum(10)
        let ts = "\(Int(Date().timeIntervalSince1970 * 1000))"
        let key = Data(aesKey.utf8)
        let pkHex = KSHex.encode(try KSCrypto.rsaPKCS1Encrypt(Data(aesKey.utf8), pkcs1Base64: Self.rsaPKCS1))
        let plain = "callback=callback&timeStamp=\(ts)"
        let ps = KSHex.encode(try KSCrypto.aesCBC(true, data: Data(plain.utf8), key: key, iv: Self.ivZero))
        let signData = Self.appId + Self.clientType + Self.v11Format + pkHex + ps + Self.v11Version
        let sign = KSCrypto.hmacSHA1Hex(key: Self.appSecret, data: signData, uppercase: true)
        var comps = URLComponents(string: "https://id6.me/auth/preauth.do")!
        comps.queryItems = [
            URLQueryItem(name: "appId", value: Self.appId),
            URLQueryItem(name: "clientType", value: Self.clientType),
            URLQueryItem(name: "format", value: Self.v11Format),
            URLQueryItem(name: "version", value: Self.v11Version),
            URLQueryItem(name: "paramKey", value: pkHex),
            URLQueryItem(name: "paramStr", value: ps),
            URLQueryItem(name: "sign", value: sign),
        ]
        guard let url = comps.url else {
            throw NSError(domain: "CT", code: 3, userInfo: [NSLocalizedDescriptionKey: "bad preauth url"])
        }
        let obj = try await Self.getJSON(url)
        let dataHex = try Self.parseID6(obj)
        guard let raw = KSHex.decode(dataHex), let inner = Self.decryptData(key: key, raw: raw) else {
            throw NSError(domain: "CT", code: 4, userInfo: [NSLocalizedDescriptionKey: "decrypt data failed"])
        }
        return try Self.parseAccess(inner)
    }

    private static func getJSON(_ url: URL) async throws -> [String: Any] {
        var req = URLRequest(url: url)
        req.timeoutInterval = 20
        req.setValue(ua, forHTTPHeaderField: "User-Agent")
        let (data, response) = try await URLSession.shared.data(for: req)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw NSError(domain: "CT", code: 5, userInfo: [NSLocalizedDescriptionKey: "HTTP error"])
        }
        let text = String(data: data, encoding: .utf8) ?? ""
        guard let obj = KSCrypto.jsonpObject(text) else {
            throw NSError(domain: "CT", code: 6, userInfo: [NSLocalizedDescriptionKey: "response parse failed"])
        }
        return obj
    }

    private static func parseID6(_ obj: [String: Any]) throws -> String {
        let result = KSCrypto.intString(obj["result"])
        let data = (obj["data"] as? String) ?? ""
        if result != "" && result != "0" {
            throw NSError(domain: "CT", code: 7, userInfo: [NSLocalizedDescriptionKey: "id6 result=\(result) msg=\((obj["msg"] as? String) ?? "")"])
        }
        guard !data.isEmpty else {
            throw NSError(domain: "CT", code: 8, userInfo: [NSLocalizedDescriptionKey: "id6 data empty"])
        }
        return data
    }

    private static func decryptData(key: Data, raw: Data) -> [String: Any]? {
        for iv in [ivZero, ivNull] {
            if let dec = try? KSCrypto.aesCBC(false, data: raw, key: key, iv: iv),
               let obj = (try? JSONSerialization.jsonObject(with: dec)) as? [String: Any] {
                return obj
            }
        }
        guard raw.count >= 16, let d1 = try? KSCrypto.aesECBDecryptBlock(data: Data(raw.prefix(16)), key: key) else {
            return nil
        }
        let heads = [
            "{\"accessToken\":\"", "{\"accessCode\":\"", "{\"access_code\":\"",
            "{\"code\":\"", "{\"result\":", "{\"data\":", "{\"token\":\"",
            "{\"number\":\"", "{\"expiredTime\":",
        ]
        for head in heads {
            var h16 = [UInt8](repeating: 0, count: 16)
            let hb = Array(head.utf8)
            for i in 0..<min(16, hb.count) { h16[i] = hb[i] }
            let iv = Data(zip(d1, h16).map { $0.0 ^ $0.1 })
            if let dec = try? KSCrypto.aesCBC(false, data: raw, key: key, iv: iv),
               let obj = (try? JSONSerialization.jsonObject(with: dec)) as? [String: Any] {
                return obj
            }
        }
        return nil
    }

    private static func parseAccess(_ obj: [String: Any]) throws -> CarrierAuthResult {
        let result = KSCrypto.intString(obj["result"])
        if result != "" && result != "0" {
            throw NSError(domain: "CT", code: 9, userInfo: [NSLocalizedDescriptionKey: "CT result=\(result) msg=\((obj["msg"] as? String) ?? "")"])
        }
        var ac = (obj["accessToken"] as? String) ?? (obj["accessCode"] as? String) ?? ""
        let phone = (obj["number"] as? String) ?? (obj["phone"] as? String) ?? ""
        if !ac.isEmpty && !ac.hasPrefix("n") { ac = "n" + ac }
        guard !ac.isEmpty else {
            throw NSError(domain: "CT", code: 10, userInfo: [NSLocalizedDescriptionKey: "CT no accessCode"])
        }
        return CarrierAuthResult(token: ac, phone: phone)
    }
}
