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
        for (_, carrier) in providers {
            let code = (carrier.mobileCountryCode ?? "") + (carrier.mobileNetworkCode ?? "")
            switch code {
            case "46000", "46002", "46004", "46007": return .cmcc
            case "46001", "46006", "46009": return .unicom
            case "46003", "46005", "46011": return .telecom
            default: continue
            }
        }
        return .unknown
    }
}
