import UIKit
import WebKit

final class WebBridge: NSObject, WKScriptMessageHandler {
    weak var coordinator: LoginCoordinator?

    func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage
    ) {
        guard message.name == "iosBridge",
              let body = message.body as? [String: Any],
              let method = body["method"] as? String else {
            return
        }
        let args = body["args"] as? [Any] ?? []
        DispatchQueue.main.async { [weak self] in
            self?.coordinator?.handleBridge(method: method, args: args)
        }
    }
}
