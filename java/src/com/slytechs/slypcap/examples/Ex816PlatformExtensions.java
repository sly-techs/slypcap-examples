/*
 * Sly Technologies SDK - Ex816PlatformExtensions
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
 * example ex816: platform extensions (Java)
 */
package com.slytechs.slypcap.examples;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypcap.SlyPcap;

/**
 * Reports which platform extensions (Windows / Npcap, Linux, BSD) the loaded
 * slypcap library supports.
 */
public final class Ex816PlatformExtensions {

    public static void main(String[] args) {
        try {
            System.out.println("platform extensions: win=" + (SlyPcap.isWinSupported() ? 1 : 0)
                    + " linux=" + (SlyPcap.isLinuxSupported() ? 1 : 0)
                    + " bsd=" + (SlyPcap.isBsdSupported() ? 1 : 0));
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        }
    }
}
