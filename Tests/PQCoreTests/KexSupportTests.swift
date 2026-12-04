import Testing
@testable import PQCore

@Suite struct KexSupportTests {
    let line = "KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"

    @Test func keepsEverythingOnNewOpenSSH() {
        let all: Set = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"]
        #expect(SSHConfigText.directive(line, keepingOnly: all) == line)
    }

    @Test func dropsAlgorithmsAnOlderOpenSSHDoesntKnow() {
        // OpenSSH before 9.9 has only the @openssh.com sntrup name.
        let old: Set = ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"]
        #expect(SSHConfigText.directive(line, keepingOnly: old) == "KexAlgorithms ^sntrup761x25519-sha512@openssh.com")
    }

    @Test func nilWhenNothingPostQuantumIsSupported() {
        #expect(SSHConfigText.directive(line, keepingOnly: ["curve25519-sha256"]) == nil)
    }

    @Test func worksWithoutAPrefix() {
        #expect(SSHConfigText.directive("KexAlgorithms a,b", keepingOnly: ["b"]) == "KexAlgorithms b")
    }
}
