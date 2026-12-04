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
package com.google.tsunami.plugins.detectors.credentials.rabbitmqoauthproxy;

import static com.google.common.base.Preconditions.checkNotNull;
import static com.google.common.collect.ImmutableList.toImmutableList;
import static com.google.tsunami.common.net.http.HttpRequest.get;
import static com.google.tsunami.common.net.http.HttpRequest.post;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.stream.Collectors.joining;

import com.google.common.annotations.VisibleForTesting;
import com.google.common.base.Ascii;
import com.google.common.base.CharMatcher;
import com.google.common.base.Splitter;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableSet;
import com.google.common.flogger.GoogleLogger;
import com.google.common.net.UrlEscapers;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.google.gson.JsonSyntaxException;
import com.google.protobuf.ByteString;
import com.google.protobuf.util.Timestamps;
import com.google.tsunami.common.data.NetworkServiceUtils;
import com.google.tsunami.common.net.http.HttpClient;
import com.google.tsunami.common.net.http.HttpHeaders;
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
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.inject.Inject;

/**
 * A {@link VulnDetector} that detects GHSA-cfvg-5q96-8mhm (RabbitMQ Management Plugin OAuth2 token
 * proxy authentication bypass).
 */
@ForWebService
@PluginInfo(
    type = PluginType.VULN_DETECTION,
    name = "RabbitMqOAuthProxyAuthBypassDetector",
    version = "0.1",
    description =
        "Detects unauthenticated OAuth2 token minting via the RabbitMQ Management Plugin token"
            + " proxy endpoint (/js/oidc-oauth/token-endpoint/:id, GHSA-cfvg-5q96-8mhm).",
    author = "Tsunami Security Scanner",
    bootstrapModule = RabbitMqOAuthProxyAuthBypassDetectorBootstrapModule.class)
public final class RabbitMqOAuthProxyAuthBypassDetector implements VulnDetector {
  private static final GoogleLogger logger = GoogleLogger.forEnclosingClass();

  @VisibleForTesting static final String VULNERABILITY_REPORT_PUBLISHER = "GOOGLE";
  @VisibleForTesting static final String VULNERABILITY_REPORT_ID = "GHSA-cfvg-5q96-8mhm";

  @VisibleForTesting
  static final String VULNERABILITY_REPORT_TITLE =
      "RabbitMQ Management Plugin OAuth2 Token Proxy Authentication Bypass (GHSA-cfvg-5q96-8mhm)";

  @VisibleForTesting
  static final String VULN_DESCRIPTION =
      "The RabbitMQ Management Plugin exposes an unauthenticated OAuth2 token proxy endpoint"
          + " (/js/oidc-oauth/token-endpoint/:id) that omits caller authorization and grant_type"
          + " validation when a confidential OAuth2 client secret (management.oauth_client_secret)"
          + " is configured. An unauthenticated attacker can read /js/oidc-oauth/bootstrap.js to"
          + " obtain the configured resource server ID and OAuth2 client ID, then submit a"
          + " client_credentials token request to the proxy endpoint, causing RabbitMQ to inject"
          + " its stored confidential client secret and mint a valid signed OAuth2 access token"
          + " from the identity provider.";

  @VisibleForTesting
  static final String RECOMMENDATION =
      "Upgrade RabbitMQ to version 4.2.13, 4.3.8, 4.4.1, or later, which restricts the OAuth2"
          + " token proxy endpoint strictly to authorization_code and refresh_token grant types."
          + " As an immediate workaround, remove management.oauth_client_secret or restrict"
          + " network access to the RabbitMQ Management HTTP listener.";

  private static final String BOOTSTRAP_PATH = "js/oidc-oauth/bootstrap.js";
  private static final String TOKEN_ENDPOINT_PREFIX = "js/oidc-oauth/token-endpoint/";
  private static final String WHOAMI_PATH = "api/whoami";
  private static final String DEFAULT_RESOURCE_ID = "rabbitmq";
  private static final int MAX_RESOURCE_SERVERS = 8;
  private static final int MIN_SIGNATURE_BYTES = 16;
  @VisibleForTesting static final int MAX_JWT_LEN = 16 * 1024;
  private static final long JWT_CLOCK_SKEW_SECONDS = 300L;
  private static final int MAX_IDENTIFIER_LEN = 256;
  private static final int MAX_SCOPES_LEN = 1024;
  @VisibleForTesting static final int MAX_DETAIL_FIELD_CHARS = 128;
  private static final int MAX_DETAIL_TAG_CHARS = 64;
  @VisibleForTesting static final int MAX_DETAIL_URL_CHARS = 512;
  @VisibleForTesting static final int MAX_WHOAMI_TAGS = 16;

  private static final Pattern BASE64URL_SEGMENT_PATTERN = Pattern.compile("^[A-Za-z0-9_-]+$");
  private static final Pattern JWS_ALG_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{2,16}$");
  private static final Pattern JS_BOOL_VAR_PATTERN =
      Pattern.compile(
          "\\b(?:var|let|const)?\\s*([A-Za-z0-9_]+)\\s*=\\s*(true|false)\\b", Pattern.MULTILINE);
  private static final Pattern JS_STRING_VAR_PATTERN =
      Pattern.compile(
          "\\b(?:var|let|const)?\\s*([A-Za-z0-9_]+)\\s*=\\s*[\"']([^\"'\\\\]+)[\"']",
          Pattern.MULTILINE);
  private static final Pattern FORBIDDEN_LIFECYCLE_PATH_PATTERN =
      Pattern.compile(
          "(?:^|[^a-zA-Z])(?i:abort(?:quit)*|delete|drop|(?:hup)+|kill(?:all)?|(?:quit)+|remove)(?:[^a-zA-Z]|$)");
  private static final Splitter SLASH_SPLITTER =
      Splitter.on(CharMatcher.anyOf("/\\")).omitEmptyStrings();

  private static final ImmutableSet<String> BROWSER_ONLY_OIDC_SCOPES =
      ImmutableSet.of("openid", "profile", "email", "offline_access");

  private final Clock utcClock;
  private final HttpClient httpClient;

  @Inject
  RabbitMqOAuthProxyAuthBypassDetector(@UtcClock Clock utcClock, HttpClient httpClient) {
    this.utcClock = checkNotNull(utcClock);
    this.httpClient = checkNotNull(httpClient).modify().setFollowRedirects(false).build();
  }

  @Override
  public ImmutableList<Vulnerability> getAdvisories() {
    return ImmutableList.of(buildBaseVulnerability());
  }

  private static Vulnerability buildBaseVulnerability() {
    return Vulnerability.newBuilder()
        .setMainId(
            VulnerabilityId.newBuilder()
                .setPublisher(VULNERABILITY_REPORT_PUBLISHER)
                .setValue(VULNERABILITY_REPORT_ID))
        .addRelatedId(
            VulnerabilityId.newBuilder().setPublisher("GHSA").setValue(VULNERABILITY_REPORT_ID))
        .setSeverity(Severity.CRITICAL)
        .setTitle(VULNERABILITY_REPORT_TITLE)
        .setDescription(VULN_DESCRIPTION)
        .setRecommendation(RECOMMENDATION)
        .build();
  }

  @Override
  public DetectionReportList detect(
      TargetInfo targetInfo, ImmutableList<NetworkService> matchedServices) {
    logger.atInfo().log(
        "RabbitMqOAuthProxyAuthBypassDetector starts detecting."); // NOMUTANTS -- informational log
    return DetectionReportList.newBuilder()
        .addAllDetectionReports(
            matchedServices.stream()
                .filter(NetworkServiceUtils::isWebService)
                .map(service ->
                    checkService(service).map(ev -> buildDetectionReport(targetInfo, service, ev)))
                .flatMap(Optional::stream)
                .collect(toImmutableList()))
        .build();
  }

  private Optional<MintedTokenEvidence> checkService(NetworkService networkService) {
    for (String rootUrl : candidateRootUrls(networkService)) {
      DiscoveryResult discovery;
      try {
        discovery = discoverOAuthProxyTargets(networkService, rootUrl);
      } catch (IOException e) {
        logger.atFine().withCause(e).log(
            "HTTP bootstrap probe failed for %s", rootUrl); // NOMUTANTS -- debug log only
        return Optional.empty();
      }
      if (discovery.targets().isEmpty()) {
        continue;
      }
      return probeProxyTargets(networkService, rootUrl, discovery);
    }
    return Optional.empty();
  }

  @VisibleForTesting
  static ImmutableList<String> candidateRootUrls(NetworkService networkService) {
    String webRootUrl =
        NetworkServiceUtils.buildWebApplicationRootUrl(
            networkService.toBuilder().clearServiceContext().build());
    String appRoot =
        networkService.getServiceContext().getWebServiceContext().getApplicationRoot().trim();
    Optional<String> resolvedAppRoot = resolveApplicationRootUrl(webRootUrl, appRoot);
    if (resolvedAppRoot.isPresent() && !resolvedAppRoot.get().equals(webRootUrl)) {
      return ImmutableList.of(resolvedAppRoot.get(), webRootUrl);
    }
    return ImmutableList.of(webRootUrl);
  }

  private static Optional<String> resolveApplicationRootUrl(String webRootUrl, String appRoot) {
    if (appRoot.isEmpty() || appRoot.equals("/")) {
      return Optional.empty();
    }
    if (containsControlChar(appRoot)
        || appRoot.indexOf('?') >= 0
        || appRoot.indexOf('#') >= 0
        || appRoot.indexOf('\\') >= 0
        || appRoot.startsWith("//")) {
      return Optional.empty();
    }

    if (appRoot.contains("://")) {
      URI baseUri;
      URI parsed;
      try {
        baseUri = new URI(webRootUrl);
        parsed = new URI(appRoot);
      } catch (URISyntaxException e) {
        return Optional.empty();
      }
      String baseScheme = baseUri.getScheme();
      String baseHost = baseUri.getHost();
      String scheme = parsed.getScheme();
      String host = parsed.getHost();
      String rawPath = parsed.getRawPath();
      if (baseScheme == null
          || baseHost == null
          || scheme == null
          || host == null
          || !Ascii.equalsIgnoreCase(scheme, baseScheme)
          || parsed.getRawUserInfo() != null
          || !Ascii.equalsIgnoreCase(stripIpv6Brackets(host), stripIpv6Brackets(baseHost))
          || effectivePort(parsed) != effectivePort(baseUri)
          || rawPath == null
          || rawPath.contains("//")
          || hasDotSegment(rawPath)) {
        return Optional.empty();
      }
      String trimmed = trimSlashes(rawPath);
      if (trimmed.isEmpty()) {
        return Optional.empty();
      }
      String normalizedPath = "/" + trimmed + "/";
      if (isForbiddenLifecyclePath(normalizedPath)) {
        return Optional.empty();
      }
      return Optional.of(webRootUrl.substring(0, webRootUrl.length() - 1) + normalizedPath);
    }

    if (appRoot.indexOf(':') >= 0 || appRoot.contains("//") || hasDotSegment(appRoot)) {
      return Optional.empty();
    }
    String trimmed = trimSlashes(appRoot);
    String encodedSegments =
        Splitter.on('/')
            .splitToStream(trimmed)
            .map(seg -> UrlEscapers.urlPathSegmentEscaper().escape(seg))
            .collect(joining("/"));
    String normalizedPath = "/" + encodedSegments + "/";
    if (isForbiddenLifecyclePath(normalizedPath)) {
      return Optional.empty();
    }
    return Optional.of(webRootUrl.substring(0, webRootUrl.length() - 1) + normalizedPath);
  }

  private static String stripIpv6Brackets(String host) {
    if (host.startsWith("[") && host.endsWith("]")) {
      return host.substring(1, host.length() - 1);
    }
    return host;
  }

  private static int effectivePort(URI uri) {
    if (uri.getPort() > 0) {
      return uri.getPort();
    }
    return Ascii.equalsIgnoreCase(uri.getScheme(), "https") ? 443 : 80;
  }

  private static String trimSlashes(String s) {
    return CharMatcher.is('/').trimFrom(s);
  }

  private static boolean containsControlChar(String s) {
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c <= 0x1F || (c >= 0x7F && c <= 0x9F)) {
        return true;
      }
    }
    return false;
  }

  private static boolean hasDotSegment(String raw) {
    for (String seg : SLASH_SPLITTER.split(raw)) {
      if (seg.equals(".") || seg.equals("..")) {
        return true;
      }
    }
    return false;
  }

  private static boolean isForbiddenLifecyclePath(String rawPath) {
    String decoded = rawPath;
    try {
      decoded = URLDecoder.decode(rawPath.replace("+", "%2B"), UTF_8);
    } catch (IllegalArgumentException ignored) {
      // Keep rawPath if malformed percent-encoding is encountered.
    }
    return FORBIDDEN_LIFECYCLE_PATH_PATTERN.matcher(decoded).find();
  }

  private static boolean isValidResourceId(String s) {
    if (s.isEmpty()
        || s.length() > MAX_IDENTIFIER_LEN
        || containsControlChar(s)
        || s.indexOf('\\') >= 0) {
      return false;
    }
    return !hasDotSegment(s);
  }

  private static boolean isValidIdentifier(String s) {
    return !s.isEmpty() && s.length() <= MAX_IDENTIFIER_LEN && !containsControlChar(s);
  }

  private static boolean isValidScopes(String s) {
    return s.length() <= MAX_SCOPES_LEN && !containsControlChar(s);
  }

  private DiscoveryResult discoverOAuthProxyTargets(NetworkService networkService, String rootUrl)
      throws IOException {
    String discoveryUrl = rootUrl + BOOTSTRAP_PATH;
    HttpResponse response =
        httpClient.send(
            get(discoveryUrl)
                .setHeaders(
                    HttpHeaders.builder()
                        .addHeader("Accept", "application/javascript, text/javascript, */*")
                        .build())
                .build(),
            networkService);
    if (!response.status().equals(HttpStatus.OK) || response.bodyString().isEmpty()) {
      return new DiscoveryResult(discoveryUrl, ImmutableList.of());
    }
    return new DiscoveryResult(discoveryUrl, parseBootstrapTargets(response.bodyString().get()));
  }

  @VisibleForTesting
  static ImmutableList<OAuthProxyTarget> parseBootstrapTargets(String jsBody) {
    Optional<String> jsonArg = extractSetOAuthSettingsJson(jsBody);
    if (jsonArg.isPresent()) {
      return parseOAuthSettingsJson(jsonArg.get());
    }
    return parseLegacyJsVariables(jsBody);
  }

  private static Optional<String> extractSetOAuthSettingsJson(String jsBody) {
    String callPrefix = "set_oauth_settings(";
    int idx = jsBody.indexOf(callPrefix);
    if (idx < 0) {
      return Optional.empty();
    }
    String rest = jsBody.substring(idx + callPrefix.length());
    int startBrace = rest.indexOf('{');
    if (startBrace < 0) {
      return Optional.empty();
    }
    rest = rest.substring(startBrace);

    int depth = 0;
    boolean inString = false;
    boolean escaped = false;
    for (int i = 0; i < rest.length(); i++) {
      char ch = rest.charAt(i);
      if (inString) {
        if (escaped) {
          escaped = false;
          continue;
        }
        if (ch == '\\') {
          escaped = true;
          continue;
        }
        if (ch == '"') {
          inString = false;
        }
        continue;
      }
      switch (ch) {
        case '"' -> inString = true;
        case '{' -> depth++;
        case '}' -> {
          depth--;
          if (depth == 0) {
            return Optional.of(rest.substring(0, i + 1));
          }
        }
        default -> {}
      }
    }
    return Optional.empty();
  }

  private static ImmutableList<OAuthProxyTarget> parseOAuthSettingsJson(String jsonText) {
    JsonObject root;
    try {
      JsonElement elem = JsonParser.parseString(jsonText);
      if (!elem.isJsonObject()) {
        return ImmutableList.of();
      }
      root = elem.getAsJsonObject();
    } catch (JsonSyntaxException e) {
      return ImmutableList.of();
    }

    Optional<Boolean> enabled = optionalBool(root, "oauth_enabled");
    if (enabled.isPresent() && !enabled.get()) {
      return ImmutableList.of();
    }

    String topClientId = stringField(root, "oauth_client_id");
    String topResourceId = stringField(root, "oauth_resource_id");
    String topScopes = stringField(root, "oauth_scopes");
    Optional<Boolean> topUseProxy = resolveUseProxyFlag(root);

    List<OAuthProxyTarget> targets = new ArrayList<>();
    boolean hasConfiguredServers = false;
    if (root.has("oauth_resource_servers") && !root.get("oauth_resource_servers").isJsonNull()) {
      ResourceServerExtraction extraction =
          extractResourceServerTargets(
              root.get("oauth_resource_servers"), topClientId, topScopes, topUseProxy);
      targets.addAll(extraction.candidates());
      hasConfiguredServers = extraction.hasConfiguredServers();
    }
    if (!hasConfiguredServers
        && !topUseProxy.equals(Optional.of(false))
        && !topClientId.isEmpty()) {
      String resId = topResourceId.isEmpty() ? DEFAULT_RESOURCE_ID : topResourceId;
      if (isValidResourceId(resId) && isValidIdentifier(topClientId) && isValidScopes(topScopes)) {
        targets.add(
            new OAuthProxyTarget(
                resId, topClientId, topScopes, topUseProxy.equals(Optional.of(true))));
      }
    }

    targets = deduplicateTargets(targets);
    if (targets.size()
        > MAX_RESOURCE_SERVERS) { // NOMUTANTS -- defensive upper bound on candidate servers
      targets = targets.subList(0, MAX_RESOURCE_SERVERS);
    }
    return ImmutableList.copyOf(targets);
  }

  private static List<OAuthProxyTarget> deduplicateTargets(List<OAuthProxyTarget> targets) {
    if (targets.size() <= 1) {
      return targets;
    }
    Set<String> seen = new HashSet<>();
    List<OAuthProxyTarget> deduped = new ArrayList<>(targets.size());
    for (OAuthProxyTarget target : targets) {
      if (seen.add(target.resourceId() + "\0" + target.clientId())) {
        deduped.add(target);
      }
    }
    return deduped;
  }

  private static ResourceServerExtraction extractResourceServerTargets(
      JsonElement rawServers, String topClientId, String topScopes, Optional<Boolean> topUseProxy) {
    List<OAuthProxyTarget> candidates = new ArrayList<>();
    boolean hasConfiguredServers = false;
    if (rawServers.isJsonObject()) {
      JsonObject serversObj = rawServers.getAsJsonObject();
      for (String mapKey : new TreeSet<>(serversObj.keySet())) {
        JsonElement val = serversObj.get(mapKey);
        if (val != null && val.isJsonObject()) {
          hasConfiguredServers = true;
          buildResourceServerTarget(
                  mapKey, val.getAsJsonObject(), topClientId, topScopes, topUseProxy)
              .ifPresent(candidates::add);
        }
      }
    } else if (rawServers.isJsonArray()) {
      JsonArray arr = rawServers.getAsJsonArray();
      for (JsonElement elem : arr) {
        if (elem != null && elem.isJsonObject()) {
          hasConfiguredServers = true;
          buildResourceServerTarget("", elem.getAsJsonObject(), topClientId, topScopes, topUseProxy)
              .ifPresent(candidates::add);
        }
      }
    }
    List<OAuthProxyTarget> ordered = new ArrayList<>(candidates.size());
    for (OAuthProxyTarget candidate : candidates) {
      if (candidate.explicitProxy()) {
        ordered.add(candidate);
      }
    }
    for (OAuthProxyTarget candidate : candidates) {
      if (!candidate.explicitProxy()) {
        ordered.add(candidate);
      }
    }
    return new ResourceServerExtraction(ordered, hasConfiguredServers);
  }

  private static Optional<OAuthProxyTarget> buildResourceServerTarget(
      String fallbackId,
      JsonObject entry,
      String topClientId,
      String topScopes,
      Optional<Boolean> topUseProxy) {
    if (optionalBool(entry, "disabled").equals(Optional.of(true))) {
      return Optional.empty();
    }
    Optional<Boolean> useProxy = resolveUseProxyFlag(entry).or(() -> topUseProxy);
    if (useProxy.equals(Optional.of(false))) {
      return Optional.empty();
    }

    String resId = stringField(entry, "id");
    if (resId.isEmpty()) {
      resId = fallbackId.trim();
    }
    String clientId = firstNonEmptyClaim(entry, "oauth_client_id", "client_id");
    if (clientId.isEmpty()) {
      clientId = topClientId;
    }
    String scopes = firstNonEmptyClaim(entry, "oauth_scopes", "scopes", "scope");
    if (scopes.isEmpty()) {
      scopes = topScopes;
    }
    if (!isValidResourceId(resId) || !isValidIdentifier(clientId) || !isValidScopes(scopes)) {
      return Optional.empty();
    }
    return Optional.of(
        new OAuthProxyTarget(resId, clientId, scopes, useProxy.equals(Optional.of(true))));
  }

  private static ImmutableList<OAuthProxyTarget> parseLegacyJsVariables(String jsBody) {
    Map<String, Boolean> boolVars = new HashMap<>();
    Matcher boolMatcher = JS_BOOL_VAR_PATTERN.matcher(jsBody);
    while (boolMatcher.find()) {
      boolVars.put(boolMatcher.group(1), Boolean.parseBoolean(boolMatcher.group(2)));
    }
    if (Objects.equals(boolVars.get("oauth_enabled"), false)
        || Objects.equals(boolVars.get("use_token_endpoint_proxy"), false)
        || Objects.equals(boolVars.get("oauth_use_token_endpoint_proxy"), false)) {
      return ImmutableList.of();
    }

    Map<String, String> strVars = new HashMap<>();
    Matcher strMatcher = JS_STRING_VAR_PATTERN.matcher(jsBody);
    while (strMatcher.find()) {
      strVars.put(strMatcher.group(1), strMatcher.group(2).trim());
    }
    String clientId = strVars.getOrDefault("oauth_client_id", "");
    if (clientId.isEmpty()) {
      return ImmutableList.of();
    }
    if (!boolVars.containsKey("oauth_enabled")
        && !strVars.containsKey("oauth_provider_url")
        && !strVars.containsKey("oauth_resource_id")) {
      return ImmutableList.of();
    }

    String resId = strVars.getOrDefault("oauth_resource_id", "");
    if (resId.isEmpty()) {
      resId = DEFAULT_RESOURCE_ID;
    }
    String scopes = strVars.getOrDefault("oauth_scopes", "");
    if (!isValidResourceId(resId) || !isValidIdentifier(clientId) || !isValidScopes(scopes)) {
      return ImmutableList.of();
    }
    return ImmutableList.of(new OAuthProxyTarget(resId, clientId, scopes, true));
  }

  private static Optional<Boolean> resolveUseProxyFlag(JsonObject obj) {
    Optional<Boolean> useProxy = optionalBool(obj, "use_token_endpoint_proxy");
    if (useProxy.isPresent()) {
      return useProxy;
    }
    return optionalBool(obj, "oauth_use_token_endpoint_proxy");
  }

  private static Optional<Boolean> optionalBool(JsonObject obj, String key) {
    if (!obj.has(key) || obj.get(key).isJsonNull()) {
      return Optional.empty();
    }
    JsonElement elem = obj.get(key);
    if (!elem.isJsonPrimitive()) {
      return Optional.empty();
    }
    JsonPrimitive prim = elem.getAsJsonPrimitive();
    if (!prim.isBoolean()) {
      return Optional.empty();
    }
    return Optional.of(prim.getAsBoolean());
  }

  private static String stringField(JsonObject obj, String key) {
    if (!obj.has(key) || obj.get(key).isJsonNull()) {
      return "";
    }
    JsonElement elem = obj.get(key);
    if (!elem.isJsonPrimitive() || !elem.getAsJsonPrimitive().isString()) {
      return "";
    }
    return elem.getAsString().trim();
  }

  private Optional<MintedTokenEvidence> probeProxyTargets(
      NetworkService networkService, String rootUrl, DiscoveryResult discovery) {
    Instant now = utcClock.instant();
    for (OAuthProxyTarget target : discovery.targets()) {
      String escapedId = UrlEscapers.urlPathSegmentEscaper().escape(target.resourceId());
      String tokenEndpointUrl = rootUrl + TOKEN_ENDPOINT_PREFIX + escapedId;
      if (isForbiddenLifecyclePath("/" + TOKEN_ENDPOINT_PREFIX + escapedId)) {
        continue;
      }

      Optional<ValidatedJwt> mintedJwt;
      try {
        mintedJwt = tryMintClientCredentialsToken(networkService, tokenEndpointUrl, target, now);
      } catch (IOException e) {
        logger.atFine().withCause(e).log(
            "Token proxy request failed for %s", tokenEndpointUrl); // NOMUTANTS -- debug log only
        return Optional.empty();
      }
      if (mintedJwt.isEmpty()) {
        continue;
      }

      ValidatedJwt jwt = mintedJwt.get();
      logger.atInfo().log( // NOMUTANTS -- informational log only
          "Confirmed unauthenticated OAuth2 token proxy minting at %s (resource_id=%s)",
          sanitizeDetailUrl(tokenEndpointUrl),
          sanitizeDetailField(target.resourceId(), MAX_DETAIL_FIELD_CHARS));
      Optional<WhoamiInfo> whoami =
          verifyTokenAgainstWhoami(networkService, rootUrl + WHOAMI_PATH, jwt.accessToken());
      return Optional.of(
          new MintedTokenEvidence(
              discovery.discoveryUrl(),
              tokenEndpointUrl,
              target.resourceId(),
              target.clientId(),
              jwt.alg(),
              jwt.subject(),
              whoami));
    }
    return Optional.empty();
  }

  private Optional<ValidatedJwt> tryMintClientCredentialsToken(
      NetworkService networkService, String tokenEndpointUrl, OAuthProxyTarget target, Instant now)
      throws IOException {
    HttpResponse response =
        postTokenRequest(networkService, tokenEndpointUrl, target.clientId(), "");
    if (response.status().equals(HttpStatus.OK)) {
      return parseAndValidateTokenResponse(response, now);
    }

    String errCode = parseOAuthErrorCode(response.bodyString().orElse(""));
    if (response.status().equals(HttpStatus.BAD_REQUEST)
        && errCode.equals("unsupported_grant_type")) {
      return Optional.empty();
    }

    String fallbackScopes = filterClientCredentialsScopes(target.scopes());
    if (response.status().equals(HttpStatus.BAD_REQUEST)
        && (errCode.equals("invalid_scope") || errCode.equals("invalid_request"))
        && !fallbackScopes.isEmpty()) {
      HttpResponse retryResp =
          postTokenRequest(networkService, tokenEndpointUrl, target.clientId(), fallbackScopes);
      if (retryResp.status().equals(HttpStatus.OK)) {
        return parseAndValidateTokenResponse(retryResp, now);
      }
    }
    return Optional.empty();
  }

  private static String filterClientCredentialsScopes(String rawScopes) {
    List<String> fields =
        Splitter.on(CharMatcher.whitespace()).omitEmptyStrings().splitToList(rawScopes);
    if (fields.isEmpty()) {
      return "";
    }
    ImmutableList<String> nonOidc =
        fields.stream()
            .filter(s -> !BROWSER_ONLY_OIDC_SCOPES.contains(Ascii.toLowerCase(s)))
            .collect(toImmutableList());
    if (!nonOidc.isEmpty()) {
      return String.join(" ", nonOidc);
    }
    return String.join(" ", fields);
  }

  private HttpResponse postTokenRequest(
      NetworkService networkService, String tokenEndpointUrl, String clientId, String scopes)
      throws IOException {
    StringBuilder form = new StringBuilder();
    form.append("client_id=")
        .append(URLEncoder.encode(clientId, UTF_8))
        .append("&grant_type=client_credentials");
    if (!scopes.isEmpty()) {
      form.append("&scope=").append(URLEncoder.encode(scopes, UTF_8));
    }
    return httpClient.send(
        post(tokenEndpointUrl)
            .setHeaders(
                HttpHeaders.builder()
                    .addHeader("Content-Type", "application/x-www-form-urlencoded")
                    .addHeader("Accept", "application/json")
                    .build())
            .setRequestBody(ByteString.copyFromUtf8(form.toString()))
            .build(),
        networkService);
  }

  private static String parseOAuthErrorCode(String body) {
    try {
      JsonElement elem = JsonParser.parseString(body);
      if (!elem.isJsonObject()) {
        return "";
      }
      return stringField(elem.getAsJsonObject(), "error");
    } catch (JsonSyntaxException e) {
      return "";
    }
  }

  @VisibleForTesting
  static Optional<ValidatedJwt> parseAndValidateTokenResponse(HttpResponse response, Instant now) {
    String contentType = response.headers().get("Content-Type").orElse("");
    if (!isJsonContentType(contentType) || response.bodyString().isEmpty()) {
      return Optional.empty();
    }
    return parseAndValidateTokenPayload(contentType, response.bodyString().get(), now);
  }

  @VisibleForTesting
  static Optional<ValidatedJwt> parseAndValidateTokenPayload(
      String contentType, String body, Instant now) {
    if (!isJsonContentType(contentType)) {
      return Optional.empty();
    }
    JsonObject parsed;
    try {
      JsonElement elem = JsonParser.parseString(body);
      if (!elem.isJsonObject()) {
        return Optional.empty();
      }
      parsed = elem.getAsJsonObject();
    } catch (JsonSyntaxException e) {
      return Optional.empty();
    }

    if (!stringField(parsed, "error").isEmpty()) {
      return Optional.empty();
    }
    String tokenType = stringField(parsed, "token_type");
    if (!tokenType.isEmpty() && !Ascii.equalsIgnoreCase(tokenType, "Bearer")) {
      return Optional.empty();
    }
    String token = stringField(parsed, "access_token");
    return validateSignedJwt(token, now);
  }

  private static boolean isJsonContentType(String contentType) {
    int semi = contentType.indexOf(';');
    String rawMedia = semi >= 0 ? contentType.substring(0, semi) : contentType;
    String mediaType = Ascii.toLowerCase(rawMedia.trim());
    return mediaType.equals("application/json") || mediaType.endsWith("+json");
  }

  @VisibleForTesting
  static Optional<ValidatedJwt> validateSignedJwt(String token, Instant now) {
    if (token.isEmpty() || token.length() > MAX_JWT_LEN) {
      return Optional.empty();
    }
    List<String> segments = Splitter.on('.').splitToList(token);
    if (segments.size() != 3) {
      return Optional.empty();
    }
    for (String seg : segments) {
      if (seg.isEmpty() || !BASE64URL_SEGMENT_PATTERN.matcher(seg).matches()) {
        return Optional.empty();
      }
    }

    byte[] headerBytes;
    byte[] payloadBytes;
    byte[] sigBytes;
    try {
      Base64.Decoder decoder = Base64.getUrlDecoder();
      headerBytes = decoder.decode(segments.get(0));
      payloadBytes = decoder.decode(segments.get(1));
      sigBytes = decoder.decode(segments.get(2));
    } catch (IllegalArgumentException e) {
      return Optional.empty();
    }
    if (sigBytes.length < MIN_SIGNATURE_BYTES) {
      return Optional.empty();
    }

    JsonObject header;
    JsonObject claims;
    try {
      JsonElement hElem = JsonParser.parseString(new String(headerBytes, UTF_8));
      JsonElement cElem = JsonParser.parseString(new String(payloadBytes, UTF_8));
      if (!hElem.isJsonObject() || !cElem.isJsonObject()) {
        return Optional.empty();
      }
      header = hElem.getAsJsonObject();
      claims = cElem.getAsJsonObject();
    } catch (JsonSyntaxException e) {
      return Optional.empty();
    }

    String alg = stringField(header, "alg");
    if (!JWS_ALG_PATTERN.matcher(alg).matches() || Ascii.equalsIgnoreCase(alg, "none")) {
      return Optional.empty();
    }

    String subject = firstNonEmptyClaim(claims, "sub", "client_id", "azp");
    if (subject.isEmpty() || !hasValidIssuerAndExpiry(claims, now)) {
      return Optional.empty();
    }
    return Optional.of(new ValidatedJwt(token, alg, subject));
  }

  private static String firstNonEmptyClaim(JsonObject claims, String... keys) {
    for (String key : keys) {
      String val = stringField(claims, key);
      if (!val.isEmpty()) {
        return val;
      }
    }
    return "";
  }

  private static boolean hasValidIssuerAndExpiry(JsonObject claims, Instant now) {
    boolean hasIss = !stringField(claims, "iss").isEmpty();
    boolean hasValidExp = false;

    if (claims.has("exp") && !claims.get("exp").isJsonNull()) {
      JsonElement exp = claims.get("exp");
      if (!exp.isJsonPrimitive() || !exp.getAsJsonPrimitive().isNumber()) {
        return false;
      }
      double expVal = exp.getAsDouble();
      long minValidExp = Math.max(0L, now.minusSeconds(JWT_CLOCK_SKEW_SECONDS).getEpochSecond());
      if (!Double.isFinite(expVal) || !(expVal > (double) minValidExp)) {
        return false;
      }
      hasValidExp = true;
    }
    return hasIss || hasValidExp;
  }

  private Optional<WhoamiInfo> verifyTokenAgainstWhoami(
      NetworkService networkService, String whoamiUrl, String accessToken) {
    HttpResponse response;
    try {
      response =
          httpClient.send(
              get(whoamiUrl)
                  .setHeaders(
                      HttpHeaders.builder()
                          .addHeader("Authorization", "Bearer " + accessToken)
                          .addHeader("Accept", "application/json")
                          .build())
                  .build(),
              networkService);
    } catch (IOException e) {
      logger.atFine().withCause(e).log(
          "Optional /api/whoami check failed for %s", whoamiUrl); // NOMUTANTS -- debug log only
      return Optional.empty();
    }

    if (!response.status().equals(HttpStatus.OK)
        || !isJsonContentType(response.headers().get("Content-Type").orElse(""))
        || response.bodyString().isEmpty()) {
      return Optional.empty();
    }

    try {
      JsonElement elem = JsonParser.parseString(response.bodyString().get());
      if (!elem.isJsonObject()) {
        return Optional.empty();
      }
      JsonObject obj = elem.getAsJsonObject();
      String name = stringField(obj, "name");
      if (name.isEmpty()) {
        return Optional.empty();
      }
      List<String> tags = new ArrayList<>();
      if (obj.has("tags") && obj.get("tags").isJsonArray()) {
        for (JsonElement tagElem : obj.getAsJsonArray("tags")) {
          if (tagElem != null && tagElem.isJsonPrimitive()) {
            tags.add(tagElem.getAsString());
          }
        }
      }
      return Optional.of(new WhoamiInfo(name, ImmutableList.copyOf(tags)));
    } catch (JsonSyntaxException e) {
      return Optional.empty();
    }
  }

  @VisibleForTesting
  static String sanitizeDetailField(String value, int maxChars) {
    StringBuilder cleaned = new StringBuilder(value.length());
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (Character.isISOControl(c) || c == '"' || c == '`' || c == '@') {
        cleaned.append(' ');
      } else {
        cleaned.append(c);
      }
    }
    String collapsed =
        String.join(
            " ",
            Splitter.on(CharMatcher.whitespace()).omitEmptyStrings().split(cleaned.toString()));
    if (collapsed.length() > maxChars) {
      return collapsed.substring(0, maxChars);
    }
    return collapsed;
  }

  @VisibleForTesting
  static String sanitizeDetailUrl(String rawUrl) {
    StringBuilder cleaned = new StringBuilder(rawUrl.length());
    for (int i = 0; i < rawUrl.length(); i++) {
      char c = rawUrl.charAt(i);
      if (Character.isISOControl(c) || Character.isWhitespace(c)) {
        continue;
      }
      switch (c) {
        case '@' -> cleaned.append("%40");
        case '"' -> cleaned.append("%22");
        case '`' -> cleaned.append("%60");
        default -> cleaned.append(c);
      }
    }
    String out = cleaned.toString();
    if (out.length() > MAX_DETAIL_URL_CHARS) {
      return out.substring(0, MAX_DETAIL_URL_CHARS);
    }
    return out;
  }

  @VisibleForTesting
  static String formatSanitizedTags(List<String> tags) {
    List<String> formatted = new ArrayList<>();
    for (String tag : tags) {
      String sanitized = sanitizeDetailField(tag, MAX_DETAIL_TAG_CHARS);
      if (sanitized.isEmpty()) {
        continue;
      }
      formatted.add("\"" + sanitized + "\"");
      if (formatted.size() >= MAX_WHOAMI_TAGS) {
        break;
      }
    }
    return "[" + String.join(", ", formatted) + "]";
  }

  private DetectionReport buildDetectionReport(
      TargetInfo targetInfo, NetworkService networkService, MintedTokenEvidence evidence) {
    StringBuilder detail =
        new StringBuilder()
            .append("Unauthenticated OAuth2 client_credentials token minted via ")
            .append(sanitizeDetailUrl(evidence.tokenEndpointUrl()))
            .append(" (bootstrap ")
            .append(sanitizeDetailUrl(evidence.discoveryUrl()))
            .append(", resource_server_id=\"")
            .append(sanitizeDetailField(evidence.resourceId(), MAX_DETAIL_FIELD_CHARS))
            .append("\", oauth_client_id=\"")
            .append(sanitizeDetailField(evidence.clientId(), MAX_DETAIL_FIELD_CHARS))
            .append("\", jws_alg=\"")
            .append(sanitizeDetailField(evidence.jwtAlg(), MAX_DETAIL_FIELD_CHARS))
            .append("\", subject=\"")
            .append(sanitizeDetailField(evidence.jwtSubject(), MAX_DETAIL_FIELD_CHARS))
            .append("\"");
    if (evidence.whoami().isPresent()) {
      WhoamiInfo whoami = evidence.whoami().get();
      detail
          .append(", /api/whoami authenticated as \"")
          .append(sanitizeDetailField(whoami.name(), MAX_DETAIL_FIELD_CHARS))
          .append("\" with tags=")
          .append(formatSanitizedTags(whoami.tags()))
          .append(")");
    } else {
      detail.append(", /api/whoami not confirmed)");
    }

    Vulnerability vuln =
        buildBaseVulnerability().toBuilder()
            .addAdditionalDetails(
                AdditionalDetail.newBuilder()
                    .setTextData(TextData.newBuilder().setText(detail.toString())))
            .build();

    return DetectionReport.newBuilder()
        .setTargetInfo(targetInfo)
        .setNetworkService(networkService)
        .setDetectionTimestamp(Timestamps.fromMillis(utcClock.instant().toEpochMilli()))
        .setDetectionStatus(DetectionStatus.VULNERABILITY_VERIFIED)
        .setVulnerability(vuln)
        .build();
  }

  @VisibleForTesting
  record OAuthProxyTarget(
      String resourceId, String clientId, String scopes, boolean explicitProxy) {}

  private record ResourceServerExtraction(
      List<OAuthProxyTarget> candidates, boolean hasConfiguredServers) {}

  private record DiscoveryResult(String discoveryUrl, ImmutableList<OAuthProxyTarget> targets) {}

  @VisibleForTesting
  record ValidatedJwt(String accessToken, String alg, String subject) {}

  private record WhoamiInfo(String name, ImmutableList<String> tags) {}

  private record MintedTokenEvidence(
      String discoveryUrl,
      String tokenEndpointUrl,
      String resourceId,
      String clientId,
      String jwtAlg,
      String jwtSubject,
      Optional<WhoamiInfo> whoami) {}
}
