import Foundation
import CoreTelephony

enum KSCarrier: String {
    case cmcc = "CM"
    case unicom = "CU"
    case telecom = "CT"
    case unknown = ""
}

enum CarrierDetector {
    static func detect() -> KSCarrier {
        let forced = (Bundle.main.object(forInfoDictionaryKey: "KSCarrier") as? String ?? "auto").uppercased()
        switch forced {
        case "CM", "CMCC": return .cmcc
        case "CU", "CUCC", "UNICOM": return .unicom
        case "CT", "CTCC", "TELECOM": return .telecom
        default: break
        }
        let info = CTTelephonyNetworkInfo()
        let providers = info.serviceSubscriberCellularProviders ?? [:]
        var ordered: [CTCarrier] = []
        if let id = info.dataServiceIdentifier, let c = providers[id] {
            ordered.append(c)
        }
        for (id, carrier) in providers where id != info.dataServiceIdentifier {
            ordered.append(carrier)
        }
        if let legacy = info.subscriberCellularProvider {
            ordered.append(legacy)
        }
        for carrier in ordered {
            let code = (carrier.mobileCountryCode ?? "") + (carrier.mobileNetworkCode ?? "")
            switch code {
            case "46000", "46002", "46004", "46007": return .cmcc
            case "46001", "46006", "46009": return .unicom
            case "46003", "46005", "46011": return .telecom
            default: break
            }
            let name = (carrier.carrierName ?? "").uppercased()
            if name.contains("移动") || name.contains("CMCC") || name.contains("CHINA MOBILE") {
                return .cmcc
            }
            if name.contains("联通") || name.contains("UNICOM") {
                return .unicom
            }
            if name.contains("电信") || name.contains("TELECOM") {
                return .telecom
            }
        }
        return .unknown
    }
}
