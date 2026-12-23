import Foundation
import Darwin

enum DeviceNetwork {
    static func cellularIPList() -> String {
        var v4: [String] = []
        var v6: [String] = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return "" }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let p = ptr {
            defer { ptr = p.pointee.ifa_next }
            let ifa = p.pointee
            guard let namePtr = ifa.ifa_name else { continue }
            let name = String(cString: namePtr)
            guard name.hasPrefix("pdp_ip") else { continue }
            guard let addr = ifa.ifa_addr else { continue }
            let family = Int32(addr.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let rc = host.withUnsafeMutableBufferPointer { buf -> Int32 in
                return getnameinfo(
                    addr,
                    socklen_t(addr.pointee.sa_len),
                    buf.baseAddress,
                    socklen_t(buf.count),
                    nil,
                    0,
                    NI_NUMERICHOST
                )
            }
            if rc == 0 {
                let s = String(cString: host)
                if family == AF_INET {
                    v4.append(s)
                } else if !s.lowercased().hasPrefix("fe80") {
                    v6.append(s)
                }
            }
        }
        freeifaddrs(ifaddr)
        return (v4 + v6).joined(separator: ",")
    }
}
