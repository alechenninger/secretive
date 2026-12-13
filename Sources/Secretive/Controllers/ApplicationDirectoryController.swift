import Foundation

struct ApplicationDirectoryController {
    private let bundleURL: URL

    init(bundleURL: URL = Bundle.main.bundleURL) {
        self.bundleURL = bundleURL
    }

    var isInApplicationsDirectory: Bool {
        let bundle = bundleURL.standardizedFileURL
        let components = bundle.pathComponents
        var directories = FileManager.default.urls(for: .allApplicationsDirectory, in: .allDomainsMask)
        if let home = Self.accountHome {
            directories.append(home.appending(component: "Applications"))
        }
        return directories.contains { components.starts(with: $0.pathComponents) }
            || bundle.path.contains("/Library/Developer/Xcode/")
    }

    // In a sandbox Foundation returns the container's home, even for a lookup
    // by user name. Read the account's actual home without assuming /Users.
    private static let accountHome: URL? = {
        var entry = unsafe passwd()
        var result: UnsafeMutablePointer<passwd>?
        let capacity = max(sysconf(_SC_GETPW_R_SIZE_MAX), 16384)
        return withUnsafeTemporaryAllocation(of: CChar.self, capacity: capacity) { buffer in
            guard unsafe getpwuid_r(getuid(), &entry, buffer.baseAddress!, buffer.count, &result) == 0,
                  unsafe result != nil, let directory = unsafe entry.pw_dir else { return nil }
            return unsafe URL(filePath: String(cString: directory), directoryHint: .isDirectory)
        }
    }()
}
