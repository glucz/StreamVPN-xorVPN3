//  Entry point of the StreamVPN tunnel system extension.
//  SPDX-License-Identifier: AGPL-3.0-only

import Foundation
import NetworkExtension

autoreleasepool {
  NEProvider.startSystemExtensionMode()
}
dispatchMain()
