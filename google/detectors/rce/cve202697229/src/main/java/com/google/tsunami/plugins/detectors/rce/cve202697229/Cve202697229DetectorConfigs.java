/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.google.tsunami.plugins.detectors.rce.cve202697229;

import com.google.tsunami.common.config.annotations.ConfigProperties;

/** Configuration properties for {@link Cve202697229Detector}. */
@ConfigProperties("plugins.google.detector.rce.cve202697229")
public final class Cve202697229DetectorConfigs {
  /**
   * Controls whether the detector may create and immediately delete ephemeral GitLab resources
   * during verification: (1) an ephemeral private empty project under authenticated default admin
   * credentials when no writable project exists, and (2) an ephemeral self-registered user and
   * private empty project when open sign-up without administrator approval is enabled.
   */
  public boolean enableSelfRegistration;
}
