/*
 * Sly Technologies SDK - example ex816: platform capability checks and Windows/Npcap extensions (C++)
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Overview
 * --------
 * Queries runtime platform capability flags (NetPcap::is_win_supported(),
 * is_linux_supported(), is_bsd_supported()) and creates an Npcap
 * sly::netpcap::win::SendQueue when built for Windows.
 *
 * Start here
 * ----------
 * main()   prints the platform extension flags
 *
 * See also
 * --------
 * <sly/netpcap.hpp>
 * c/ex816_platform_extensions.c
 */

#include <iostream>
#include <exception>

#include <sly/netpcap.hpp>

using namespace sly::netpcap;

int main()
{
    try {
        std::cout << "platform extensions: win=" << (NetPcap::is_win_supported() ? 1 : 0)
                  << " linux=" << (NetPcap::is_linux_supported() ? 1 : 0)
                  << " bsd=" << (NetPcap::is_bsd_supported() ? 1 : 0) << '\n';

#ifdef _WIN32
        win::SendQueue sq(65536u);
        std::cout << "created a 65536-byte Npcap send queue\n";
#endif
        return 0;
    } catch (const std::exception &ex) {
        std::cerr << "error: " << ex.what() << '\n';
        return 1;
    }
}
