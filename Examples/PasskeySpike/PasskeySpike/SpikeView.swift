import AuthKitCore
import SwiftUI

/// The real-device passkey spike: email code → register passkey → sign out → passkey sign-in → JWT claims.
/// Errors are shown raw on purpose; this screen is for diagnosing, not for users.
struct SpikeView: View {
    @AppStorage("serverURL") private var serverURL = "http://192.168.1.10:3130"
    @AppStorage("rpID") private var rpID =
        Bundle.main.object(forInfoDictionaryKey: "SpikeRelyingPartyID") as? String
        ?? "fullplate.app"
    @State private var client: AuthClient?
    @State private var email = ""
    @State private var code = ""
    @State private var codeSent = false
    @State private var busy = false
    @State private var log: [String] = []
    @State private var claims: [(String, String)] = []

    var body: some View {
        NavigationStack {
            Form {
                Section("Server") {
                    TextField("Auth URL", text: $serverURL)
                        .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    TextField("Passkey RP ID", text: $rpID)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    Button("Connect") { connect() }
                    if let client { Text("State: \(describe(client.state))").font(.footnote) }
                }

                if let client {
                    if client.state.user == nil {
                        Section("1. Sign in with an email code") {
                            TextField("Email", text: $email)
                                .keyboardType(.emailAddress).textInputAutocapitalization(.never)
                            Button("Send code") { act("send code") { try await client.sendEmailCode(to: email) } }
                            if codeSent {
                                TextField("Code", text: $code).keyboardType(.numberPad)
                                Button("Verify") {
                                    act("verify code") { try await client.verifyEmailCode(email: email, code: code) }
                                }
                            }
                        }
                        Section("4. Sign in with the passkey") {
                            Button("Sign in with passkey") {
                                act("passkey sign-in") { try await client.signInWithPasskey() }
                            }
                        }
                    } else {
                        Section("2. Register a passkey") {
                            Button("Register passkey") {
                                act("register passkey") { try await client.registerPasskey(name: "Spike iPhone") }
                            }
                            Button("List passkeys") { act("list passkeys") { try await client.listPasskeys() } }
                        }
                        Section("3. Sign out") {
                            Button("Sign out") { act("sign out") { await client.signOut() } }
                        }
                        Section("5. JWT") {
                            Button("Get JWT") { Task { await loadClaims() } }
                            ForEach(claims, id: \.0) { key, value in
                                LabeledContent(key, value: value).font(.footnote.monospaced())
                            }
                        }
                    }
                }

                Section("Log") {
                    ForEach(Array(log.enumerated().reversed()), id: \.offset) { _, line in
                        Text(line).font(.caption.monospaced()).textSelection(.enabled)
                    }
                }
            }
            .navigationTitle("Passkey spike")
            .disabled(busy)
            .onAppear { if client == nil { connect() } }
        }
    }

    private func connect() {
        guard let url = URL(string: serverURL.trimmingCharacters(in: .whitespaces)), url.host != nil else {
            log.append("Bad server URL")
            return
        }
        let config = AuthConfiguration(
            baseURL: url, store: KeychainCredentialStore(service: "authkit-spike"),
            passkeyRelyingPartyID: rpID.isEmpty ? nil : rpID)
        let client = AuthClient(configuration: config)
        self.client = client
        claims = []
        log.append("Connected to \(url.absoluteString), rpID \(rpID)")
        Task { await client.restore() }
    }

    private func act<T>(_ name: String, _ action: @escaping () async throws -> T) {
        busy = true
        Task {
            defer { busy = false }
            do {
                let result = try await action()
                if name == "send code" { codeSent = true }
                log.append("✓ \(name): \(String(describing: result))")
            } catch {
                log.append("✗ \(name): \(String(describing: error))")
            }
        }
    }

    private func loadClaims() async {
        guard let client else { return }
        do {
            let jwt = try await client.backendToken()
            claims = jwt.claims.keys.sorted().map { ($0, jwt.claims[$0]!.displayString) }
            log.append("✓ JWT for \(jwt.subject ?? "?")")
        } catch {
            log.append("✗ JWT: \(String(describing: error))")
        }
    }

    private func describe(_ state: AuthState) -> String {
        switch state {
        case .unknown: "unknown"
        case .signedOut: "signed out"
        case .signedIn(let user): "signed in as \(user.email)"
        }
    }
}
