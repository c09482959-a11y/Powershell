# Third-party source attribution — engineering candidate

This source tree contains an independently adapted, read-only interpretation
of the Windows Code Integrity Operational channel split DWORD capacity.

Upstream: HotCakeX/Harden-Windows-Security
Pinned commit: f6cfff90e2baebdc866dfdfaebed01fc6c4eba77
Original path: AppControl Manager/Others/EventLogUtility.cs
Upstream source SHA-256: c587dc42c3e14b3776d656ee4a55a5f32b969b292e3b5f47a6dd882835fe6faf
Adapted local path: src/Hardening.Windows/ReadOnlyCodeIntegrityLogCapacity.cs

The adapted implementation only reads registry configuration and uses no
upstream monitoring service, WinUI framework, elevation, policy writes,
or event-log mutation. It does not confer App Control admission.

## Upstream MIT license notice (preserved verbatim)

MIT License

Copyright (c) 2023-Present - Violet Hansen - (aka HotCakeX on GitHub) - Email Address: spynetgirl@outlook.com

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

See here for more information: https:github.com/HotCakeX/Harden-Windows-Security/blob/main/LICENSE
