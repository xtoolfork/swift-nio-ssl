//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

#if os(Windows)
@_implementationOnly import CNIOBoringSSL
import WinSDK

/// Adds the certificates of the Windows system ROOT store (the local machine's
/// and the current user's trusted roots) to `store`: the platform trust on
/// Windows, as the CA bundle files are on Linux.
internal func loadWindowsSystemRoots(into store: OpaquePointer) throws {
    guard let systemStore = "ROOT".withCString(encodedAs: UTF16.self, { CertOpenSystemStoreW(0, $0) }) else {
        throw NIOSSLError.failedToLoadCertificate
    }
    defer { CertCloseStore(systemStore, 0) }

    var added = 0
    var context = CertEnumCertificatesInStore(systemStore, nil)
    while let certificate = context {
        var bytes = UnsafePointer<UInt8>(certificate.pointee.pbCertEncoded)
        let length = Int(certificate.pointee.cbCertEncoded)
        if let x509 = CNIOBoringSSL_d2i_X509(nil, &bytes, CLong(length)) {
            // A certificate already present (in both stores) is not an error.
            if CNIOBoringSSL_X509_STORE_add_cert(store, x509) == 1 {
                added += 1
            }
            CNIOBoringSSL_X509_free(x509)
        }
        context = CertEnumCertificatesInStore(systemStore, certificate)
    }
    CNIOBoringSSL_ERR_clear_error()

    if added == 0 {
        throw NIOSSLError.failedToLoadCertificate
    }
}
#endif
