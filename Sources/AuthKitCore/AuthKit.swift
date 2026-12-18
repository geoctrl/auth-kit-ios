/// Library version and the server versions it supports.
public enum AuthKitVersion {
    public static let current = "0.2.0"
    /// The auth-kit-server versions this release works with.
    public static let supportedServer = ">=0.1.4 <0.2.0"

    /// True when `serverVersion` (from `GET /health`) is in ``supportedServer``.
    public static func supports(serverVersion: String) -> Bool {
        let parts = serverVersion.split(separator: "-")[0].split(separator: ".").compactMap { Int($0) }
        guard parts.count == 3 else { return false }
        return parts[0] == 0 && parts[1] == 1 && parts[2] >= 4
    }
}
