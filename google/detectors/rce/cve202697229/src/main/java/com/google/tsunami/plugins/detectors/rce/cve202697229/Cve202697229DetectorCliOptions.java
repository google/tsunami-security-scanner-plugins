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

import com.beust.jcommander.Parameter;
import com.beust.jcommander.Parameters;
import com.google.tsunami.common.cli.CliOption;

/** Command-line options for {@link Cve202697229Detector}. */
@Parameters(separators = "=")
public final class Cve202697229DetectorCliOptions implements CliOption {
  @Parameter(
      names = "--cve-2026-97229-enable-self-registration",
      arity = 1,
      description =
          "Allow creating and deleting ephemeral GitLab verification resources (ephemeral private"
              + " project when default admin credentials have zero writable projects, or ephemeral"
              + " user self-registration and project when open sign-up is active).")
  public Boolean enableSelfRegistration;

  @Override
  public void validate() {}
}
