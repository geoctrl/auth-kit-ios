import AuthKitCore
import Foundation

/// Stands in for ASWebAuthenticationSession with plain HTTP: follows redirects one hop at a time and stops at the
/// app link or when the browser would leave for the provider. No cookies, like a fresh browser session.
@MainActor
final class HTTPBrowser: WebAuthenticationPresenting {
    struct Visit {
        var opened: URL
        /// Where the auth server sent the browser first.
        var firstLocation: URL?
        var setCookies: [String]
    }
    var visits: [Visit] = []
    /// Open the URL this many extra times first (to spend a single-use code), then return where the last open ends.
    var extraOpens = 0

    private let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        return URLSession(configuration: config)
    }()

    func authenticate(url: URL, callback: URL) async throws -> URL {
        var result = url
        for _ in 0...extraOpens { result = try await open(url, callback: callback) }
        return result
    }

    private func open(_ start: URL, callback: URL) async throws -> URL {
        var url = start
        var visit = Visit(opened: start, firstLocation: nil, setCookies: [])
        defer { visits.append(visit) }
        for _ in 0..<10 {
            let (_, response) = try await session.data(for: URLRequest(url: url), delegate: NoRedirects())
            guard let http = response as? HTTPURLResponse, (300..<400).contains(http.statusCode),
                let location = http.value(forHTTPHeaderField: "Location"),
                let next = URL(string: location, relativeTo: url)?.absoluteURL
            else { throw AuthError.credentialUnavailable("Browser stopped at \(url)") }
            if visit.firstLocation == nil { visit.firstLocation = next }
            visit.setCookies += http.value(forHTTPHeaderField: "Set-Cookie").map { [$0] } ?? []
            if next.absoluteString.hasPrefix(callback.absoluteString) { return next }
            if next.host != start.host { return next }  // off to the provider
            url = next
        }
        throw AuthError.credentialUnavailable("Too many redirects")
    }
}

private final class NoRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest
    ) async -> URLRequest? { nil }
}
