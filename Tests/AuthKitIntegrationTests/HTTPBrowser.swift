import AuthKitCore
import Foundation

/// Stands in for ASWebAuthenticationSession with plain HTTP: follows redirects one hop at a time and stops at the
/// app link or when the browser would leave for the provider. Each open is one browser session: it starts with
/// no cookies and keeps the ones it gets across hops, as the real sheet does.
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
    /// Return this instead of where the browser ended (after really opening the URL), to stand in for a provider.
    var forcedResult: URL?

    private let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        return URLSession(configuration: config)
    }()

    func authenticate(url: URL, callback: URL) async throws -> URL {
        var result = url
        for _ in 0...extraOpens { result = try await open(url, callback: callback) }
        return forcedResult ?? result
    }

    private func open(_ start: URL, callback: URL) async throws -> URL {
        var url = start
        var visit = Visit(opened: start, firstLocation: nil, setCookies: [])
        defer { visits.append(visit) }
        let jar = HTTPCookieStorage.sharedCookieStorage(forGroupContainerIdentifier: UUID().uuidString)
        for _ in 0..<10 {
            var request = URLRequest(url: url)
            request.httpShouldHandleCookies = false
            for (k, v) in HTTPCookie.requestHeaderFields(with: jar.cookies(for: url) ?? []) {
                request.setValue(v, forHTTPHeaderField: k)
            }
            let (_, response) = try await session.data(for: request, delegate: NoRedirects())
            guard let http = response as? HTTPURLResponse, (300..<400).contains(http.statusCode),
                let location = http.value(forHTTPHeaderField: "Location"),
                let next = URL(string: location, relativeTo: url)?.absoluteURL
            else { throw AuthError.credentialUnavailable("Browser stopped at \(url)") }
            if visit.firstLocation == nil { visit.firstLocation = next }
            visit.setCookies += http.value(forHTTPHeaderField: "Set-Cookie").map { [$0] } ?? []
            let fields = http.allHeaderFields.reduce(into: [String: String]()) { r, p in
                if let k = p.key as? String, let v = p.value as? String { r[k] = v }
            }
            jar.setCookies(
                HTTPCookie.cookies(withResponseHeaderFields: fields, for: url), for: url, mainDocumentURL: nil)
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
