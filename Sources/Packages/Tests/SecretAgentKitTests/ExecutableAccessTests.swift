import Foundation
@testable import SecretAgentKit
import Testing

@Suite struct ExecutableAccessTests {
    @Test func bookmarksAreLimitedToOneExactFile() throws {
        let file = URL(filePath: "/extensions/tool-1/bin/runner")
        #expect(ExecutableAccess.matches(file, path: file.path))
        for different in ["/extensions/tool-2/bin/runner", "/extensions/tool-1/bin/other",
                          "/extensions/tool-1/bin", "/extensions/tool-1/bin/Runner", ""] {
            #expect(!ExecutableAccess.matches(file, path: different))
        }
        #expect(!ExecutableAccess.matches(URL(string: "https://example.org/extensions/tool-1/bin/runner")!, path: file.path))
        #expect(!ExecutableAccess.matches(file, path: file.path, stale: true))
    }

    @Test func wrongFilesAndDirectoriesDoNotSaveAccess() throws {
        let suite = UUID().uuidString
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let access = ExecutableAccess(defaults: defaults)
        let file = URL(filePath: "/usr/bin/true")
        let directory = file.deletingLastPathComponent()
        #expect(throws: (any Error).self) { try access.remember(file, for: "/usr/bin/false") }
        #expect(throws: (any Error).self) { try access.remember(directory, for: directory.path) }
        #expect(access.paths.isEmpty)
        #expect(access.withAccess(to: file.path) { true } == nil)
    }
}
