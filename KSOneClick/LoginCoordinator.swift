import UIKit
import WebKit

final class LoginCoordinator {
    weak var presenter: UIViewController?
    weak var webView: WKWebView?
    private let cmcc = CMCCPureClient()
    private var running = false

    func handleBridge(method: String, args: [Any]) {
        switch method {
        case "retryExtract", "startAll3", "retry", "maybeStartAll3":
            startLogin()
        case "recheckWifi":
            NSLog("bridge recheckWifi")
        case "openWifiSettings":
            if let url = URL(string: UIApplication.openSettingsURLString) {
                UIApplication.shared.open(url)
            }
        case "openJump":
            if let s = args.first as? String, let url = URL(string: s) {
                UIApplication.shared.open(url)
            }
        case "getDeviceInfo":
            NSLog("bridge getDeviceInfo")
        default:
            NSLog("bridge method=\(method)")
        }
    }

    func startLogin() {
        guard !running else { return }
        running = true
        KSDevLog.shared.log("login_start", [:])
        Task { [weak self] in
            guard let self = self else { return }
            do {
                let carrier = CarrierDetector.detect()
                let result: CarrierAuthResult
                let carrierTitle: String
                switch carrier {
                case .cmcc:
                    KSDevLog.shared.log("cmcc_net", ["cells": DeviceNetwork.cellularIPList()])
                    let r = try await self.cmcc.requestToken()
                    result = CarrierAuthResult(token: r.token, phone: r.securityPhone)
                    carrierTitle = "移动"
                    KSDevLog.shared.log("cmcc_ok", [
                        "resultCode": r.resultCode,
                        "token": r.token,
                        "tokenLen": r.token.count,
                        "phone": r.securityPhone,
                        "scrip": r.scrip,
                        "scripLen": r.scrip.count,
                    ])
                case .telecom:
                    result = try await CTPureClient().requestAccessCode()
                    carrierTitle = "电信"
                    KSDevLog.shared.log("ct_ok", [
                        "token": result.token,
                        "tokenLen": result.token.count,
                        "phone": result.phone,
                    ])
                case .unicom:
                    KSDevLog.shared.log("cu_net", ["cells": DeviceNetwork.cellularIPList()])
                    result = try await CUPureClient().requestAccessCode()
                    carrierTitle = "联通"
                    KSDevLog.shared.log("cu_ok", [
                        "token": result.token,
                        "tokenLen": result.token.count,
                        "phone": result.phone,
                    ])
                case .unknown:
                    throw NSError(
                        domain: "KSOneClick",
                        code: 1002,
                        userInfo: [NSLocalizedDescriptionKey: "未识别到运营商 SIM（可在 Info.plist 配 KSCarrier）"]
                    )
                }
                do {
                    let ks = try await KuaishouLogin.login(carrier: carrier, token: result.token, phone: result.phone)
                    KSDevLog.shared.log("kuaishou_ok", [
                        "carrier": carrier.rawValue,
                        "uid": ks.uid,
                        "phone": ks.phone,
                        "ckLen": ks.ck.count,
                        "ckHead": String(ks.ck.prefix(24)),
                    ])
                    await self.showAlert(
                        title: "登录成功",
                        message: "\(carrierTitle) uid=\(ks.uid) phone=\(ks.phone)\nCK=\(ks.ck.prefix(24))..."
                    )
                } catch {
                    KSDevLog.shared.log("kuaishou_error", [
                        "carrier": carrier.rawValue,
                        "error": error.localizedDescription,
                    ])
                    await self.showAlert(
                        title: "\(carrierTitle) 取号成功",
                        message: "phone=\(result.phone)\nKuaishou: \(error.localizedDescription)"
                    )
                }
            } catch {
                KSDevLog.shared.log("login_error", ["error": error.localizedDescription])
                await self.showAlert(title: "取号失败", message: error.localizedDescription)
            }
            self.running = false
        }
    }

    @MainActor
    private func showAlert(title: String, message: String) {
        let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "OK", style: .default))
        presenter?.present(alert, animated: true)
    }
}
