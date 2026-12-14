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
package com.google.tsunami.plugins.detectors.rce.cve2026110264;

import static com.google.common.base.Preconditions.checkNotNull;
import static com.google.common.collect.ImmutableList.toImmutableList;
import static com.google.tsunami.common.net.http.HttpRequest.get;
import static com.google.tsunami.common.net.http.HttpRequest.post;
import static java.nio.charset.StandardCharsets.UTF_8;

import com.google.common.base.CharMatcher;
import com.google.common.base.Splitter;
import com.google.common.collect.ImmutableList;
import com.google.common.flogger.GoogleLogger;
import com.google.common.net.UrlEscapers;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import com.google.protobuf.ByteString;
import com.google.protobuf.util.Timestamps;
import com.google.tsunami.common.data.NetworkServiceUtils;
import com.google.tsunami.common.net.http.HttpClient;
import com.google.tsunami.common.net.http.HttpHeaders;
import com.google.tsunami.common.net.http.HttpRequest;
import com.google.tsunami.common.net.http.HttpResponse;
import com.google.tsunami.common.net.http.HttpStatus;
import com.google.tsunami.common.time.UtcClock;
import com.google.tsunami.plugin.PluginType;
import com.google.tsunami.plugin.VulnDetector;
import com.google.tsunami.plugin.annotations.ForWebService;
import com.google.tsunami.plugin.annotations.PluginInfo;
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
import java.io.IOException;
import java.net.URLEncoder;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.inject.Inject;

/**
 * A {@link VulnDetector} that detects GitLab CE/EE &amp; Onigmo Regular Expression Range Repeat
 * 16-bit Integer Overflow RCE (CVE-2026-110264).
 */
@PluginInfo(
    type = PluginType.VULN_DETECTION,
    name = "Cve2026110264Detector",
    version = "0.1",
    description =
        "Detects GitLab CE/EE org-ruby Org-mode #+TODO: Onigmo 16-bit MemNumType range-repeat"
            + " integer overflow RCE (CVE-2026-110264).",
    author = "Tsunami Team (tsunami-dev@google.com)",
    bootstrapModule = Cve2026110264DetectorBootstrapModule.class)
@ForWebService
public final class Cve2026110264Detector implements VulnDetector {
  private static final GoogleLogger logger = GoogleLogger.forEnclosingClass();

  private static final int RANGE_REPEAT_COUNT = 32768;
  private static final int MAX_DISCOVERED_PROJECTS = 5;
  private static final int MAX_PROJECT_PATH_LENGTH = 512;
  private static final int MAX_RESPONSE_BODY_LENGTH = 1024 * 1024;
  private static final String RANGE_REPEAT_ATOM = "a{,9}";
  private static final String VERIFIED_CANARY = "TSUNAMI_VERIFIED";
  private static final String HEADING_SUFFIX = "HeadingEnd";
  private static final String DEFAULT_BRANCH = "main";

  private static final Pattern CSRF_META_PATTERN =
      Pattern.compile("name=\"csrf-token\"\\s+content=\"([\\x21\\x23-\\x7E]+)\"");
  private static final Splitter PATH_SEGMENT_SPLITTER = Splitter.on('/');
  private static final CharMatcher PROJECT_SEGMENT_CHAR_MATCHER =
      CharMatcher.inRange('A', 'Z')
          .or(CharMatcher.inRange('a', 'z'))
          .or(CharMatcher.inRange('0', '9'))
          .or(CharMatcher.anyOf("_.-"));
  private static final CharMatcher BRANCH_NAME_CHAR_MATCHER = CharMatcher.inRange('!', '~');
  private static final CharMatcher DOT_CHAR_MATCHER = CharMatcher.is('.');
  private static final Pattern EXPLORE_ANCHOR_TAG_PATTERN = Pattern.compile("<a\\s[^<>]*>");
  private static final Pattern EXPLORE_CLASS_ATTR_PATTERN = htmlAttributePattern("class");
  private static final Splitter CLASS_TOKEN_SPLITTER =
      Splitter.on(CharMatcher.whitespace()).omitEmptyStrings();
  private static final Pattern EXPLORE_HREF_ATTR_PATTERN = htmlAttributePattern("href");

  // Require whitespace or a closing quote before the attribute name so `data-class=`/`data-href=`
  // are excluded while adjacent attributes without spaces (`class="project"href="..."`) still
  // match.
  private static Pattern htmlAttributePattern(String attributeName) {
    return Pattern.compile("(?:\\s|[\"'])" + Pattern.quote(attributeName) + "=\"([^\"]*)\"");
  }

  private static final ByteString ORG_PROBE_FORM_BODY = buildOrgProbeFormBody();

  private final Clock utcClock;
  private final HttpClient httpClient;

  @Inject
  Cve2026110264Detector(@UtcClock Clock utcClock, HttpClient httpClient) {
    this.utcClock = checkNotNull(utcClock);
    // Disable redirects to prevent off-target SSRF and CSRF/session cookie leakage on 3xx
    // responses.
    this.httpClient = checkNotNull(httpClient).modify().setFollowRedirects(false).build();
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

  private Optional<DetectionReport> checkService(TargetInfo targetInfo, NetworkService service) {
    String rootUrl = NetworkServiceUtils.buildWebApplicationRootUrl(service);
    Optional<SignInSession> sessionOpt = fetchSignInSession(service, rootUrl + "users/sign_in");
    if (sessionOpt.isEmpty()) {
      return Optional.empty();
    }
    SignInSession session = sessionOpt.get();

    ImmutableList<GitLabProject> projects = discoverPublicProjects(service, rootUrl);
    for (GitLabProject project : projects) {
      String escapedBranch = UrlEscapers.urlPathSegmentEscaper().escape(project.defaultBranch);
      String previewUrl =
          String.format(
              "%s%s/-/preview/%s/README.org?file_path=README.org",
              rootUrl, project.pathWithNamespace, escapedBranch);
      if (probeOrgPreview(service, previewUrl, session)) {
        return Optional.of(buildDetectionReport(targetInfo, service, previewUrl));
      }
    }
    return Optional.empty();
  }

  private Optional<SignInSession> fetchSignInSession(NetworkService service, String signInUrl) {
    Optional<HttpResponse> responseOpt =
        sendOkRequest(
            get(signInUrl).withEmptyHeaders().build(), service, "fetch GitLab sign-in page");
    if (responseOpt.isEmpty()) {
      return Optional.empty();
    }
    HttpResponse response = responseOpt.get();
    Matcher matcher = CSRF_META_PATTERN.matcher(response.bodyString().get());
    if (!matcher.find()) {
      return Optional.empty();
    }
    String csrfToken = matcher.group(1);
    String cookieHeader = extractCookieHeader(response.headers());
    return Optional.of(new SignInSession(csrfToken, cookieHeader));
  }

  private static String extractCookieHeader(HttpHeaders headers) {
    List<String> cookiePairs = new ArrayList<>();
    for (String setCookie : headers.getAll("Set-Cookie")) {
      int semicolonIndex = setCookie.indexOf(';');
      String pair =
          (semicolonIndex >= 0 ? setCookie.substring(0, semicolonIndex) : setCookie).trim();
      if (!pair.isEmpty()) {
        cookiePairs.add(pair);
      }
    }
    return String.join("; ", cookiePairs);
  }

  private ImmutableList<GitLabProject> discoverPublicProjects(
      NetworkService service, String rootUrl) {
    ImmutableList<GitLabProject> apiProjects =
        discoverApiProjects(
            service, rootUrl + "api/v4/projects?simple=true&per_page=" + MAX_DISCOVERED_PROJECTS);
    if (!apiProjects.isEmpty()) {
      return apiProjects;
    }
    return discoverExploreProjects(service, rootUrl + "explore/projects");
  }

  private ImmutableList<GitLabProject> discoverApiProjects(NetworkService service, String apiUrl) {
    Optional<HttpResponse> responseOpt =
        sendOkRequest(get(apiUrl).withEmptyHeaders().build(), service, "query GitLab projects API");
    if (responseOpt.isEmpty()) {
      return ImmutableList.of();
    }
    try {
      JsonElement parsed = JsonParser.parseString(responseOpt.get().bodyString().get());
      if (!parsed.isJsonArray()) {
        return ImmutableList.of();
      }
      JsonArray array = parsed.getAsJsonArray();
      ImmutableList.Builder<GitLabProject> projects = ImmutableList.builder();
      int count = 0;
      for (JsonElement element : array) {
        if (!element.isJsonObject()) {
          continue;
        }
        JsonObject obj = element.getAsJsonObject();
        String path = getJsonString(obj, "path_with_namespace");
        if (!isValidProjectPath(path)) {
          continue;
        }
        String rawBranch = getJsonString(obj, "default_branch");
        String branch = isValidBranchName(rawBranch) ? rawBranch : DEFAULT_BRANCH;
        projects.add(new GitLabProject(path, branch));
        count++;
        if (count >= MAX_DISCOVERED_PROJECTS) {
          break;
        }
      }
      return projects.build();
    } catch (JsonParseException e) {
      logger.atFine().withCause(e).log(
          "Failed to parse GitLab projects API %s", apiUrl); // NOMUTANTS -- diagnostic logging
      return ImmutableList.of();
    }
  }

  private static boolean isValidProjectPath(String path) {
    if (path.isEmpty() || path.length() > MAX_PROJECT_PATH_LENGTH) {
      return false;
    }
    int segmentCount = 0;
    for (String segment : PATH_SEGMENT_SPLITTER.split(path)) {
      if (segment.isEmpty()
          || segment.equals(".")
          || segment.equals("..")
          || !PROJECT_SEGMENT_CHAR_MATCHER.matchesAllOf(segment)) {
        return false;
      }
      segmentCount++;
    }
    return segmentCount >= 2;
  }

  private static boolean isValidBranchName(String branch) {
    return !branch.isEmpty()
        && BRANCH_NAME_CHAR_MATCHER.matchesAllOf(branch)
        && !DOT_CHAR_MATCHER.matchesAllOf(branch);
  }

  private static String getJsonString(JsonObject obj, String field) {
    JsonElement el = obj.get(field);
    if (el == null || !el.isJsonPrimitive()) {
      return "";
    }
    return el.getAsString();
  }

  private ImmutableList<GitLabProject> discoverExploreProjects(
      NetworkService service, String exploreUrl) {
    Optional<HttpResponse> responseOpt =
        sendOkRequest(
            get(exploreUrl).withEmptyHeaders().build(), service, "query GitLab explore page");
    if (responseOpt.isEmpty()) {
      return ImmutableList.of();
    }
    String appRootPrefix = extractApplicationRootPrefix(service);
    Matcher tagMatcher = EXPLORE_ANCHOR_TAG_PATTERN.matcher(responseOpt.get().bodyString().get());
    Set<String> seen = new LinkedHashSet<>();
    ImmutableList.Builder<GitLabProject> builder = ImmutableList.builder();
    while (tagMatcher.find() && seen.size() < MAX_DISCOVERED_PROJECTS) {
      String tag = tagMatcher.group();
      if (!hasExploreProjectClass(tag)) {
        continue;
      }
      Matcher hrefMatcher = EXPLORE_HREF_ATTR_PATTERN.matcher(tag);
      if (!hrefMatcher.find() || !hrefMatcher.group(1).startsWith("/")) {
        continue;
      }
      String path = hrefMatcher.group(1).substring(1);
      if (path.startsWith(appRootPrefix)) {
        path = path.substring(appRootPrefix.length());
      }
      if (isValidProjectPath(path) && seen.add(path)) {
        builder.add(new GitLabProject(path, DEFAULT_BRANCH));
      }
    }
    return builder.build();
  }

  // Separate `class="..."` extraction from whitespace token matching to avoid quadratic
  // backtracking on unclosed `class="` attributes and false matches on hyphenated classes.
  private static boolean hasExploreProjectClass(String tag) {
    Matcher classMatcher = EXPLORE_CLASS_ATTR_PATTERN.matcher(tag);
    while (classMatcher.find()) {
      for (String token : CLASS_TOKEN_SPLITTER.split(classMatcher.group(1))) {
        if (token.equals("project")) {
          return true;
        }
      }
    }
    return false;
  }

  private static String extractApplicationRootPrefix(NetworkService service) {
    String appRoot =
        CharMatcher.is('/')
            .trimFrom(service.getServiceContext().getWebServiceContext().getApplicationRoot());
    return appRoot.isEmpty() ? "" : appRoot + "/";
  }

  private boolean probeOrgPreview(
      NetworkService service, String previewUrl, SignInSession session) {
    try {
      HttpHeaders.Builder headersBuilder =
          HttpHeaders.builder()
              .addHeader("Content-Type", "application/x-www-form-urlencoded")
              .addHeader("Accept", "text/html")
              .addHeader("X-CSRF-Token", session.csrfToken)
              .addHeader("X-Requested-With", "XMLHttpRequest");
      if (!session.cookieHeader.isEmpty()) {
        headersBuilder.addHeader("Cookie", session.cookieHeader);
      }

      Optional<HttpResponse> responseOpt =
          sendOkRequest(
              post(previewUrl)
                  .setHeaders(headersBuilder.build())
                  .setRequestBody(ORG_PROBE_FORM_BODY)
                  .build(),
              service,
              "probe GitLab Org preview");
      if (responseOpt.isEmpty()) {
        return false;
      }
      return isVulnerableOrgPreviewResponse(responseOpt.get().bodyString().get());
    } catch (IllegalArgumentException e) {
      logger.atFine().withCause(e).log(
          "Failed to probe GitLab Org preview %s", previewUrl); // NOMUTANTS -- diagnostic logging
      return false;
    }
  }

  private Optional<HttpResponse> sendOkRequest(
      HttpRequest request, NetworkService service, String failureDescription) {
    try {
      HttpResponse response = httpClient.send(request, service);
      if (response.status() != HttpStatus.OK || response.bodyString().isEmpty()) {
        return Optional.empty();
      }
      // Bound untrusted HTML/JSON payload parsing to prevent excessive parser or regex work.
      if (response.bodyString().get().length() > MAX_RESPONSE_BODY_LENGTH) {
        return Optional.empty();
      }
      return Optional.of(response);
    } catch (IOException | IllegalArgumentException e) {
      logger.atFine().withCause(e).log(
          "Failed to %s %s", failureDescription, request.url()); // NOMUTANTS -- diagnostic logging
      return Optional.empty();
    }
  }

  /**
   * Verifies the 3-way differential outcome of {@link #buildOrgProbeFormBody}:
   *
   * <ul>
   *   <li>Unpatched Onigmo + unescaped {@code org-ruby} compiles {@code
   *       ^.+:|a{,9}{32768}:TSUNAMI_VERIFIED\s*} without error; at match time, the leading {@code
   *       ^.+:} alternation branch greedily strips up to the final {@code :} without executing the
   *       overflowed range-repeat opcodes, rendering {@code <h1 ...>TSUNAMI_VERIFIED
   *       HeadingEnd...</h1>}.
   *   <li>Patched Onigmo rejects compilation with {@code ONIGERR_TOO_MANY_RANGE_REPEAT} (HTTP 500).
   *   <li>Patched {@code org-ruby} ({@code Regexp.escape}) strips the entire literal keyword,
   *       rendering {@code <h1>HeadingEnd</h1>}.
   *   <li>Generic echo servers reflect the raw {@code a{,9}} quantifiers unchanged.
   * </ul>
   */
  private static boolean isVulnerableOrgPreviewResponse(String body) {
    return body.contains("<h1")
        && body.contains(">" + VERIFIED_CANARY + " " + HEADING_SUFFIX)
        && !body.contains(RANGE_REPEAT_ATOM);
  }

  /**
   * Constructs an Org-mode document whose {@code #+TODO:} keyword places 32,768 {@code a{,9}}
   * quantifiers in the second branch of an alternation ({@code .+:|a{,9}...:TSUNAMI_VERIFIED}) so
   * Onigmo compiles all 32,768 range repeats while {@code match_at} short-circuits on the leading
   * {@code ^.+:} branch without dereferencing negative {@code repeat_stk} indices.
   */
  private static ByteString buildOrgProbeFormBody() {
    String keyword = ".+:|" + RANGE_REPEAT_ATOM.repeat(RANGE_REPEAT_COUNT) + ":" + VERIFIED_CANARY;
    String content = String.format("#+TODO: %s\n* %s %s\n", keyword, keyword, HEADING_SUFFIX);
    String encoded = "content=" + URLEncoder.encode(content, UTF_8);
    return ByteString.copyFromUtf8(encoded);
  }

  private DetectionReport buildDetectionReport(
      TargetInfo targetInfo, NetworkService service, String verifiedUrl) {
    return DetectionReport.newBuilder()
        .setTargetInfo(targetInfo)
        .setNetworkService(service)
        .setDetectionTimestamp(Timestamps.fromMillis(utcClock.instant().toEpochMilli()))
        .setDetectionStatus(DetectionStatus.VULNERABILITY_VERIFIED)
        .setVulnerability(
            buildBaseVulnerability().toBuilder()
                .addAdditionalDetails(
                    AdditionalDetail.newBuilder()
                        .setTextData(
                            TextData.newBuilder()
                                .setText(
                                    String.format(
                                        "Verified CVE-2026-110264 on %s via Org-mode #+TODO:"
                                            + " 32,768-quantifier range-repeat MemNumType"
                                            + " overflow.",
                                        verifiedUrl)))))
        .build();
  }

  private static Vulnerability buildBaseVulnerability() {
    return Vulnerability.newBuilder()
        .setMainId(VulnerabilityId.newBuilder().setPublisher("GOOGLE").setValue("CVE-2026-110264"))
        .addRelatedId(VulnerabilityId.newBuilder().setPublisher("CVE").setValue("CVE-2026-110264"))
        .setSeverity(Severity.CRITICAL)
        .setTitle(
            "GitLab CE/EE & Onigmo Regular Expression Range Repeat 16-bit Integer Overflow RCE"
                + " (CVE-2026-110264)")
        .setDescription(
            "The target GitLab instance is vulnerable to CVE-2026-110264. When rendering or"
                + " previewing an Org-mode (.org) document, org-ruby (<= 0.9.12) interpolates"
                + " user-defined #+TODO: keywords directly into Regexp.new(\"^#{@keyword}\\\\s*\")"
                + " in Orgmode::Headline#parse_keywords without Regexp.escape. In Ruby's Onigmo"
                + " regular expression engine prior to the CVE-2026-110264 fix,"
                + " compile_range_repeat_node increments reg->num_repeat and truncates the repeat"
                + " index to a signed 16-bit MemNumType (short, max 32,767) without checking for"
                + " 16-bit signed integer overflow. Supplying 32,768 range-repeat quantifiers"
                + " overflows the repeat index negative, enabling out-of-bounds memory indexing"
                + " before repeat_stk in match_at and remote code execution.")
        .setRecommendation(
            "Upgrade GitLab CE/EE to version 18.11.13, 19.0.10, 19.1.9, 19.2.9, 19.3.6, 19.4.3,"
                + " 19.5.1, or later, which rejects regular expressions when"
                + " (MemNumType)reg->num_repeat <= 0 with ONIGERR_TOO_MANY_RANGE_REPEAT and escapes"
                + " #+TODO: keywords in org-ruby.")
        .build();
  }

  private static final class SignInSession {
    final String csrfToken;
    final String cookieHeader;

    SignInSession(String csrfToken, String cookieHeader) {
      this.csrfToken = csrfToken;
      this.cookieHeader = cookieHeader;
    }
  }

  private static final class GitLabProject {
    final String pathWithNamespace;
    final String defaultBranch;

    GitLabProject(String pathWithNamespace, String defaultBranch) {
      this.pathWithNamespace = pathWithNamespace;
      this.defaultBranch = defaultBranch;
    }
  }
}
