import UIKit
import WebKit

final class GateViewController: UIViewController, WKNavigationDelegate {
    private let webBridge = WebBridge()
    private let coordinator = LoginCoordinator()
    private var webView: WKWebView!

    private let bridgeShim = """
    (function () {
      if (window.AndroidBridge) { return; }
      function call(name, args) {
        try {
          window.webkit.messageHandlers.iosBridge.postMessage({
            method: String(name),
            args: Array.prototype.slice.call(args || [])
          });
        } catch (e) {}
      }
      window.AndroidBridge = new Proxy({}, {
        get: function (_, prop) {
          if (typeof prop !== 'string' || prop === 'then' || prop === 'toJSON') { return undefined; }
          return function () { call(prop, arguments); };
        }
      });
    })();
    """

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        KSDevLog.shared.log("app_start", [
            "bundle": Bundle.main.bundleIdentifier ?? "",
            "version": Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "",
        ])

        let config = WKWebViewConfiguration()
        config.userContentController.addUserScript(
            WKUserScript(source: bridgeShim, injectionTime: .atDocumentStart, forMainFrameOnly: false)
        )
        config.userContentController.add(webBridge, name: "iosBridge")

        webView = WKWebView(frame: .zero, configuration: config)
        webView.translatesAutoresizingMaskIntoConstraints = false
        webView.navigationDelegate = self
        webView.allowsBackForwardNavigationGestures = true
        view.addSubview(webView)
        NSLayoutConstraint.activate([
            webView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            webView.topAnchor.constraint(equalTo: view.topAnchor),
            webView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])

        webBridge.coordinator = coordinator
        coordinator.presenter = self
        coordinator.webView = webView
        webView.load(URLRequest(url: GateConfig.gateURL))
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        NSLog("gate loaded promo=\(GateConfig.promo)")
        KSDevLog.shared.log("gate_loaded", [:])
        DispatchQueue.main.async { [weak self] in
            self?.coordinator.startLogin()
        }
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        NSLog("gate didFail: \(error.localizedDescription)")
    }

    deinit {
        webView?.configuration.userContentController.removeScriptMessageHandler(forName: "iosBridge")
    }
}
