/*
 * Sly Technologies SDK - example ex816: platform capability checks and Windows/Npcap extensions (C)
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
 * Queries runtime platform capability flags (sly_netpcap_has_win(),
 * sly_netpcap_has_linux(), sly_netpcap_has_bsd()) and creates
 * an Npcap send queue with
 * sly_netpcap_win_send_queue_create() when built for Windows.
 *
 * Start here
 * ----------
 * main()   prints the platform extension flags
 *
 * See also
 * --------
 * <sly/netpcap.h>
 * <sly/netpcap_win.h>
 * cpp/ex816_platform_extensions.cpp
 */

#include <stdio.h>

#include <sly/common/error.h>
#include <sly/netpcap.h>

int main(void)
{
    printf("platform extensions: win=%d linux=%d bsd=%d\n",
        sly_netpcap_has_win() ? 1 : 0,
        sly_netpcap_has_linux() ? 1 : 0,
        sly_netpcap_has_bsd() ? 1 : 0);

#ifdef _WIN32
    {
        sly_error_info_t err;
        sly_netpcap_win_send_queue_t *sq;

        sly_error_info_init(&err);
        sq = sly_netpcap_win_send_queue_create(65536u, &err);
        if (sq == NULL) {
            fprintf(stderr, "win_send_queue_create failed: %s\n", err.message);
            return 1;
        }
        printf("created a 65536-byte Npcap send queue\n");
        sly_netpcap_win_send_queue_destroy(sq);
    }
#endif
    return 0;
}
