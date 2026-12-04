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

import static com.google.common.base.Preconditions.checkNotNull;
import static com.google.common.collect.ImmutableList.toImmutableList;

import com.google.common.annotations.VisibleForTesting;
import com.google.common.base.Ascii;
import com.google.common.base.CharMatcher;
import com.google.common.collect.ImmutableList;
import com.google.protobuf.util.Timestamps;
import com.google.tsunami.common.data.NetworkServiceUtils;
import com.google.tsunami.common.net.http.HttpClient;
import com.google.tsunami.common.net.http.HttpResponse;
import com.google.tsunami.common.net.http.HttpStatus;
import com.google.tsunami.common.time.UtcClock;
import com.google.tsunami.plugin.PluginType;
import com.google.tsunami.plugin.VulnDetector;
import com.google.tsunami.plugin.annotations.ForWebService;
import com.google.tsunami.plugin.annotations.PluginInfo;
import com.google.tsunami.plugins.detectors.rce.cve202697229.Annotations.EnableSelfRegistration;
import com.google.tsunami.proto.AdditionalDetail;
import com.google.tsunami.proto.DetectionReport;
import com.google.tsunami.proto.DetectionReportList;
import com.google.tsunami.proto.DetectionStatus;
import com.google.tsunami.proto.NetworkService;
import com.google.tsunami.proto.Severity;
import com.google.tsunami.proto.TargetInfo;
import com.google.tsunami.proto.TextData;
import com.google.tsunami.proto.Vulnerability;
import com.google.tsunami.proto.VulnerabilityId;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import javax.inject.Inject;

/**
 * A {@link VulnDetector} that detects the GitLab CI/CD Onigmo regular expression compiler signed
 * 32-bit integer overflow RCE vulnerability (CVE-2026-97229).
 */
@ForWebService
@PluginInfo(
    type = PluginType.VULN_DETECTION,
    name = "Cve202697229Detector",
    version = "0.1",
    description =
        "Detects the GitLab CI/CD Onigmo regular expression compiler integer overflow RCE"
            + " vulnerability (CVE-2026-97229).",
    author = "Tsunami Team (tsunami-dev@google.com)",
    bootstrapModule = Cve202697229DetectorBootstrapModule.class)
public final class Cve202697229Detector implements VulnDetector {

  @VisibleForTesting static final String VULNERABILITY_REPORT_PUBLISHER = "GOOGLE";
  @VisibleForTesting static final String VULNERABILITY_REPORT_ID = "CVE-2026-97229";

  @VisibleForTesting
  static final String VULNERABILITY_REPORT_TITLE =
      "GitLab CI/CD Onigmo Regex Compiler Integer Overflow RCE (CVE-2026-97229)";

  @VisibleForTesting
  static final String VULN_DESCRIPTION =
      "GitLab Community Edition (CE) and Enterprise Edition (EE) versions 19.2.0 through 19.2.7,"
          + " 19.3.0 through 19.3.4, and 19.4.0 through 19.4.1 bundle a Ruby 3.3.12 Onigmo regular"
          + " expression engine vulnerable to a signed 32-bit integer overflow in"
          + " compile_length_quantifier_node and compile_quantifier_node (CVE-2026-97229). GitLab's"
          + " CI/CD rule validator (Gitlab::Ci::Build::Rules::Rule::Clause.compile_regexp)"
          + " restricts repeat counts via REPEAT_BOUND, which can be bypassed using Onigmo inline"
          + " comments inside quantifier braces (for example, {0,100000(?#)}), allowing an attacker"
          + " who can lint or evaluate a CI/CD configuration to trigger memory corruption and"
          + " arbitrary code execution on the GitLab server.";

  @VisibleForTesting
  static final String VULN_RECOMMENDATION =
      "Upgrade GitLab CE/EE to version 19.4.2, 19.3.5, 19.2.8, or later. For installations using a"
          + " system-managed Ruby runtime rather than Omnibus packages, also upgrade Ruby to"
          + " 3.3.13, 3.4.12, 4.0.9, or later, and enable administrator approval for new user"
          + " sign-ups if open registration is not required.";

  @VisibleForTesting
  static final String BENIGN_CI_YAML =
      """
      tsunami_check:
        script: echo ok
        rules:
          - exists:
              regexp: '^README\\.md$'
      """;

  @VisibleForTesting
  static final String OVERFLOW_PROBE_CI_YAML =
      """
      tsunami_check:
        script: echo ok
        rules:
          - exists:
              regexp: '(?~(?:\u0100[[:word:]][[:word:]][[:word:]][[:word:]]){0,100000(?#)})'
      """;

  @VisibleForTesting static final int MAX_ERROR_DETAIL_LENGTH = 256;
  @VisibleForTesting static final int MAX_RELATIVE_PATH_LENGTH = 512;

  private static final CharMatcher NON_PRINTABLE_ASCII =
      CharMatcher.inRange(' ', '~').negate().precomputed();

  // Capped at 3 well-known default/seed GitLab admin credential pairs ("5iveL!fe" is GitLab's
  // historical default initial root password from db/fixtures/production/001_admin.rb prior to 14.0
  // and common Omnibus/Docker seed scripts, paired with "root"/"password" and "admin"/"5iveL!fe")
  // so scanning stays well below Devise's default 10-attempt account lockout threshold.
  private static final ImmutableList<CredentialPair> DEFAULT_GITLAB_CREDENTIALS =
      ImmutableList.of(
          new CredentialPair("root", "5iveL!fe"),
          new CredentialPair("root", "password"),
          new CredentialPair("admin", "5iveL!fe"));

  private final Clock utcClock;
  private final HttpClient noRedirectHttpClient;
  private final boolean enableSelfRegistration;
  private final SecureRandom secureRandom;

  @Inject
  Cve202697229Detector(
      @UtcClock Clock utcClock,
      HttpClient httpClient,
      @EnableSelfRegistration boolean enableSelfRegistration) {
    this.utcClock = checkNotNull(utcClock);
    this.noRedirectHttpClient = checkNotNull(httpClient).modify().setFollowRedirects(false).build();
    this.enableSelfRegistration = enableSelfRegistration;
    this.secureRandom = new SecureRandom();
  }

  @Override
  public ImmutableList<Vulnerability> getAdvisories() {
    return ImmutableList.of(buildBaseVulnerability());
  }

  @Override
  public DetectionReportList detect(
      TargetInfo targetInfo, ImmutableList<NetworkService> matchedServices) {
    return DetectionReportList.newBuilder()
        .addAllDetectionReports(
            matchedServices.stream()
                .filter(NetworkServiceUtils::isWebService)
                .map(service -> checkService(targetInfo, service))
                .flatMap(Optional::stream)
                .collect(toImmutableList()))
        .build();
  }

  private Optional<DetectionReport> checkService(
      TargetInfo targetInfo, NetworkService networkService) {
    for (String rootUrl : candidateRootUrls(networkService)) {
      Optional<DetectionReport> report = probeGitLabRoot(targetInfo, networkService, rootUrl);
      if (report.isPresent()) {
        return report;
      }
    }
    return Optional.empty();
  }

  private static ImmutableList<String> candidateRootUrls(NetworkService networkService) {
    NetworkService bareService =
        networkService.toBuilder()
            .setServiceContext(
                networkService.getServiceContext().toBuilder()
                    .setWebServiceContext(
                        networkService.getServiceContext().getWebServiceContext().toBuilder()
                            .clearApplicationRoot()))
            .build();
    String bareRoot =
        GitLabSession.stripTrailingSlash(NetworkServiceUtils.buildWebApplicationRootUrl(bareService));
    String appRoot =
        GitLabSession.stripSlashes(
            networkService.getServiceContext().getWebServiceContext().getApplicationRoot().trim());
    if (!GitLabSession.isValidRelativePath(appRoot)) {
      return ImmutableList.of(bareRoot);
    }
    return ImmutableList.of(bareRoot + "/" + appRoot, bareRoot);
  }

  private Optional<DetectionReport> probeGitLabRoot(
      TargetInfo targetInfo, NetworkService networkService, String rootUrl) {
    if (!new GitLabSession(noRedirectHttpClient, networkService, rootUrl).isGitLabSignInPage()) {
      return Optional.empty();
    }

    // Path 1: Check well-known default admin credentials.
    for (CredentialPair cred : DEFAULT_GITLAB_CREDENTIALS) {
      DefaultCredAttempt attempt = tryDefaultCredential(rootUrl, networkService, cred);
      if (attempt.authenticated()) {
        return attempt
            .evidence()
            .map(ev -> buildDetectionReport(targetInfo, networkService, rootUrl, ev));
      }
    }

    // Path 2: Optional ephemeral self-registration + private empty project + immediate cleanup.
    if (!enableSelfRegistration) {
      return Optional.empty();
    }
    return trySelfRegistration(rootUrl, networkService)
        .map(ev -> buildDetectionReport(targetInfo, networkService, rootUrl, ev));
  }

  private DefaultCredAttempt tryDefaultCredential(
      String rootUrl, NetworkService networkService, CredentialPair cred) {
    GitLabSession session = new GitLabSession(noRedirectHttpClient, networkService, rootUrl);
    Optional<HttpResponse> getResp = session.get("/users/sign_in");
    if (getResp.isEmpty() || getResp.get().status() != HttpStatus.OK) {
      return DefaultCredAttempt.unauthenticated();
    }
    Optional<String> tokenOpt =
        GitLabSession.extractFormToken(getResp.get().bodyString().orElse(""), "/users/sign_in");
    if (tokenOpt.isEmpty()) {
      return DefaultCredAttempt.unauthenticated();
    }

    Map<String, String> form = new LinkedHashMap<>();
    form.put("authenticity_token", tokenOpt.get());
    form.put("user[login]", cred.username());
    form.put("user[password]", cred.password());

    Optional<HttpResponse> postResp = session.postForm("/users/sign_in", form);
    if (postResp.isEmpty() || !GitLabSession.isSuccessfulAuthRedirect(postResp.get())) {
      return DefaultCredAttempt.unauthenticated();
    }

    if (!session.loadDashboardCsrfToken()) {
      return DefaultCredAttempt.unauthenticated();
    }

    Optional<String> existingProject = session.findWritableProject();
    boolean createdEphemeral = false;
    String projectPath = existingProject.orElse("");
    if (projectPath.isEmpty()) {
      if (!enableSelfRegistration) {
        return DefaultCredAttempt.authenticatedSafe();
      }
      Optional<String> ephemeralOpt =
          session.createEphemeralProject("glcheck-" + randomHexNonce());
      if (ephemeralOpt.isEmpty()) {
        return DefaultCredAttempt.authenticatedSafe();
      }
      projectPath = ephemeralOpt.get();
      createdEphemeral = true;
    }

    try {
      String verifiedPath = projectPath;
      return session
          .verifyDifferentialCiLint(verifiedPath)
          .map(
              msg ->
                  DefaultCredAttempt.vulnerable(
                      new DetectionEvidence("default_credentials", verifiedPath, msg)))
          .orElseGet(DefaultCredAttempt::authenticatedSafe);
    } finally {
      if (createdEphemeral) {
        session.deleteProject(projectPath);
      }
    }
  }

  private Optional<DetectionEvidence> trySelfRegistration(
      String rootUrl, NetworkService networkService) {
    GitLabSession session = new GitLabSession(noRedirectHttpClient, networkService, rootUrl);
    Optional<HttpResponse> signUpResp = session.get("/users/sign_up");
    if (signUpResp.isEmpty() || signUpResp.get().status() != HttpStatus.OK) {
      return Optional.empty();
    }
    String signUpHtml = signUpResp.get().bodyString().orElse("");
    if (!GitLabSession.hasSignUpForm(signUpHtml)) {
      return Optional.empty();
    }
    Optional<String> signUpTokenOpt = GitLabSession.extractFormToken(signUpHtml, "/users");
    if (signUpTokenOpt.isEmpty()) {
      return Optional.empty();
    }

    String nonce = randomHexNonce();
    String username = "glcheck_" + nonce;
    // Use the RFC 2606 reserved .invalid TLD (guaranteed NXDOMAIN at the DNS root) so outbound
    // confirmation or notification mail can never be routed to a real domain while still passing
    // GitLab's email syntax validation.
    String email = username + "@example.invalid";
    String ephemeralPassword = generateEphemeralPassword();

    Map<String, String> form = new LinkedHashMap<>();
    form.put("authenticity_token", signUpTokenOpt.get());
    form.put("new_user[first_name]", "Security");
    form.put("new_user[last_name]", "Verifier");
    form.put("new_user[username]", username);
    form.put("new_user[email]", email);
    form.put("new_user[password]", ephemeralPassword);

    Optional<HttpResponse> regResp = session.postForm("/users", form);
    if (regResp.isEmpty() || !GitLabSession.isSuccessfulAuthRedirect(regResp.get())) {
      return Optional.empty();
    }

    try {
      if (!session.loadDashboardCsrfToken()) {
        return Optional.empty();
      }

      Optional<String> ephemeralPath =
          session.createEphemeralProject("glcheck-" + randomHexNonce());
      if (ephemeralPath.isEmpty()) {
        return Optional.empty();
      }
      try {
        return session
            .verifyDifferentialCiLint(ephemeralPath.get())
            .map(msg -> new DetectionEvidence("self_registration", ephemeralPath.get(), msg));
      } finally {
        session.deleteProject(ephemeralPath.get());
      }
    } finally {
      session.deleteSelfRegisteredUser(username, ephemeralPassword);
    }
  }

  private String randomHexNonce() {
    byte[] bytes = new byte[4];
    secureRandom.nextBytes(bytes);
    return HexFormat.of().formatHex(bytes);
  }

  // Generates a fresh per-registration random password (16 random bytes encoded as URL-safe
  // Base64 with a fixed mixed-class prefix to satisfy GitLab password complexity rules) so
  // self-registered accounts never share a hardcoded static password if cleanup fails.
  private String generateEphemeralPassword() {
    byte[] bytes = new byte[16];
    secureRandom.nextBytes(bytes);
    return "Ts9!" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private static String sanitizeErrorDetail(String errorDetail) {
    String cleaned = NON_PRINTABLE_ASCII.replaceFrom(errorDetail, ' ').trim();
    return Ascii.truncate(cleaned, MAX_ERROR_DETAIL_LENGTH, "...");
  }

  private static Vulnerability buildBaseVulnerability() {
    return Vulnerability.newBuilder()
        .setMainId(
            VulnerabilityId.newBuilder()
                .setPublisher(VULNERABILITY_REPORT_PUBLISHER)
                .setValue(VULNERABILITY_REPORT_ID))
        .addRelatedId(VulnerabilityId.newBuilder().setPublisher("CVE").setValue("CVE-2026-97229"))
        .setSeverity(Severity.CRITICAL)
        .setTitle(VULNERABILITY_REPORT_TITLE)
        .setDescription(VULN_DESCRIPTION)
        .setRecommendation(VULN_RECOMMENDATION)
        .build();
  }

  private DetectionReport buildDetectionReport(
      TargetInfo targetInfo,
      NetworkService networkService,
      String rootUrl,
      DetectionEvidence evidence) {
    String detail =
        String.format(
            "Verified GitLab CVE-2026-97229 Onigmo 32-bit quantifier length overflow on"
                + " %s/%s/-/ci/lint (mode=%s): %s",
            rootUrl,
            Ascii.truncate(evidence.projectPath(), MAX_RELATIVE_PATH_LENGTH, "..."),
            evidence.authMode(),
            sanitizeErrorDetail(evidence.errorDetail()));
    Vulnerability vuln =
        buildBaseVulnerability().toBuilder()
            .addAdditionalDetails(
                AdditionalDetail.newBuilder()
                    .setDescription("Differential CI Lint Onigmo Regex Compilation Verification")
                    .setTextData(TextData.newBuilder().setText(detail)))
            .build();
    return DetectionReport.newBuilder()
        .setTargetInfo(targetInfo)
        .setNetworkService(networkService)
        .setDetectionTimestamp(Timestamps.fromMillis(utcClock.instant().toEpochMilli()))
        .setDetectionStatus(DetectionStatus.VULNERABILITY_VERIFIED)
        .setVulnerability(vuln)
        .build();
  }

  private record CredentialPair(String username, String password) {}

  private record DetectionEvidence(String authMode, String projectPath, String errorDetail) {}

  private record DefaultCredAttempt(boolean authenticated, Optional<DetectionEvidence> evidence) {
    static DefaultCredAttempt unauthenticated() {
      return new DefaultCredAttempt(false, Optional.empty());
    }

    static DefaultCredAttempt authenticatedSafe() {
      return new DefaultCredAttempt(true, Optional.empty());
    }

    static DefaultCredAttempt vulnerable(DetectionEvidence evidence) {
      return new DefaultCredAttempt(true, Optional.of(evidence));
    }
  }
}
