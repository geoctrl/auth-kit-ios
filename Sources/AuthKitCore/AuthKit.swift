/// Library version and the server versions it supports.
public enum AuthKitVersion {
    public static let current = "0.1.1"
    /// The auth-kit-server versions this release works with. `linkWithRedirect` needs 0.1.2 or later.
    public static let supportedServer = ">=0.1.0 <0.2.0"

    /// True when `serverVersion` (from `GET /health`) is in ``supportedServer``.
    public static func supports(serverVersion: String) -> Bool {
        let parts = serverVersion.split(separator: "-")[0].split(separator: ".").compactMap { Int($0) }
        guard parts.count == 3 else { return false }
        return parts[0] == 0 && parts[1] == 1
    }
}
