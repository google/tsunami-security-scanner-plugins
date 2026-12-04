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

import static com.google.tsunami.common.net.http.HttpRequest.post;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.stream.Collectors.joining;

import com.google.common.base.Ascii;
import com.google.common.base.Strings;
import com.google.common.collect.ImmutableMap;
import com.google.common.flogger.GoogleLogger;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import com.google.protobuf.ByteString;
import com.google.tsunami.common.net.http.HttpClient;
import com.google.tsunami.common.net.http.HttpHeaders;
import com.google.tsunami.common.net.http.HttpRequest;
import com.google.tsunami.common.net.http.HttpResponse;
import com.google.tsunami.common.net.http.HttpStatus;
import com.google.tsunami.proto.NetworkService;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Stateful HTTP session for interacting with a single GitLab root URL (cookie jar, CSRF token,
 * GraphQL project queries, ephemeral project/user lifecycle, and differential CI lint checks).
 */
final class GitLabSession {
  private static final GoogleLogger logger = GoogleLogger.forEnclosingClass();

  private static final String CI_JOB_NAME = "tsunami_check";

  // Printable non-whitespace ASCII header characters (0x21..0x7E) excluding '"' (0x22).
  private static final String HEADER_SAFE_TOKEN = "[\\x21\\x23-\\x7E]+";
  private static final String FORM_CLOSE_TAG = "</form>";

  // Restrict extracted tokens to printable non-whitespace ASCII header characters (excluding '"')
  // so untrusted HTML cannot inject control characters (e.g., CR/LF) into HTTP headers. Match
  // attribute boundaries with SafeRE-compatible (?:^|[\s"']) instead of \b so hyphenated data-*
  // attributes (e.g., data-track-action, data-value) cannot shadow real HTML attributes.
  private static final Pattern META_CSRF_PATTERN_1 =
      Pattern.compile("<meta\\s+name=\"csrf-token\"\\s+content=\"(" + HEADER_SAFE_TOKEN + ")\"");
  private static final Pattern META_CSRF_PATTERN_2 =
      Pattern.compile("<meta\\s+content=\"(" + HEADER_SAFE_TOKEN + ")\"\\s+name=\"csrf-token\"");
  private static final Pattern FORM_OPEN_TAG_PATTERN =
      Pattern.compile("<form\\b[^<>]*>", Pattern.CASE_INSENSITIVE);
  private static final Pattern FORM_ACTION_PATTERN =
      Pattern.compile("(?:^|[\\s\"'])action=\"([^\"]*)\"", Pattern.CASE_INSENSITIVE);
  private static final Pattern INPUT_TAG_PATTERN =
      Pattern.compile("<input\\b[^<>]*>", Pattern.CASE_INSENSITIVE);
  private static final Pattern INPUT_AUTH_NAME_PATTERN =
      Pattern.compile("(?:^|[\\s\"'])name=\"authenticity_token\"", Pattern.CASE_INSENSITIVE);
  private static final Pattern INPUT_VALUE_PATTERN =
      Pattern.compile(
          "(?:^|[\\s\"'])value=\"(" + HEADER_SAFE_TOKEN + ")\"", Pattern.CASE_INSENSITIVE);

  static boolean hasSignUpForm(String html) {
    return html.contains("name=\"new_user[username]\"");
  }

  static boolean isSuccessfulAuthRedirect(HttpResponse resp) {
    HttpStatus status = resp.status();
    if (status != HttpStatus.FOUND && status != HttpStatus.SEE_OTHER) {
      return false;
    }
    Optional<String> pathOpt = extractLocationPath(resp);
    if (pathOpt.isEmpty()) {
      return false;
    }
    String lower = stripTrailingSlash(Ascii.toLowerCase(pathOpt.get()));
    return !lower.endsWith("/users/sign_in")
        && !lower.endsWith("/users/sign_up")
        && !lower.contains("/users/password/")
        && !lower.contains("/users/almost_there");
  }

  // Scans <form> tags linearly with indexOf("</form>") rather than a dotall <form>...</form>
  // regex to avoid quadratic/cubic backtracking (ReDoS) on pathological unclosed <form> HTML.
  // Ascii.toLowerCase preserves 1:1 UTF-16 index alignment with the original HTML string.
  static Optional<String> extractFormToken(String html, String actionSuffix) {
    String lowerHtml = Ascii.toLowerCase(html);
    Matcher formMatcher = FORM_OPEN_TAG_PATTERN.matcher(html);
    int searchFrom = 0;
    while (formMatcher.find(searchFrom)) {
      searchFrom = formMatcher.end();
      Matcher actionMatcher = FORM_ACTION_PATTERN.matcher(formMatcher.group());
      if (!actionMatcher.find() || !actionMatcher.group(1).endsWith(actionSuffix)) {
        continue;
      }
      int closeIdx = lowerHtml.indexOf(FORM_CLOSE_TAG, searchFrom);
      if (closeIdx < 0) {
        break;
      }
      String inner = html.substring(searchFrom, closeIdx);
      searchFrom = closeIdx + FORM_CLOSE_TAG.length();
      Optional<String> token = extractAuthenticityInputValue(inner);
      if (token.isPresent()) {
        return token;
      }
    }
    return extractCsrfToken(html);
  }

  static boolean isValidRelativePath(String path) {
    if (path.isEmpty()
        || path.length() > Cve202697229Detector.MAX_RELATIVE_PATH_LENGTH
        || path.startsWith("/")
        || path.contains("..")) {
      return false;
    }
    for (int i = 0; i < path.length(); i++) {
      char c = path.charAt(i);
      if (c <= 0x20 || c >= 0x7f || c == '?' || c == '#' || c == '\\') {
        return false;
      }
    }
    return true;
  }

  static String stripSlashes(String s) {
    int start = 0;
    int end = s.length();
    while (start < end && s.charAt(start) == '/') {
      start++;
    }
    while (end > start && s.charAt(end - 1) == '/') {
      end--;
    }
    return s.substring(start, end);
  }

  static String stripTrailingSlash(String s) {
    int end = s.length();
    while (end > 0 && s.charAt(end - 1) == '/') {
      end--;
    }
    return s.substring(0, end);
  }

  private final HttpClient httpClient;
  private final NetworkService networkService;
  private final String rootUrl;
  private final Map<String, String> cookies = new LinkedHashMap<>();
  private String csrfToken = "";

  GitLabSession(HttpClient httpClient, NetworkService networkService, String rootUrl) {
    this.httpClient = httpClient;
    this.networkService = networkService;
    this.rootUrl = rootUrl;
  }

  boolean isGitLabSignInPage() {
    Optional<HttpResponse> respOpt = get("/users/sign_in");
    if (respOpt.isEmpty() || respOpt.get().status() != HttpStatus.OK) {
      return false;
    }
    String body = respOpt.get().bodyString().orElse("");
    if (extractCsrfToken(body).isEmpty() && extractFormToken(body, "/users/sign_in").isEmpty()) {
      return false;
    }
    return hasGitLabSessionCookie() || hasGitLabHtmlMarkers(body);
  }

  boolean loadDashboardCsrfToken() {
    Optional<HttpResponse> dashResp = get("/dashboard/projects");
    if (dashResp.isEmpty() || dashResp.get().status() != HttpStatus.OK) {
      return false;
    }
    Optional<String> authCsrfOpt = extractCsrfToken(dashResp.get().bodyString().orElse(""));
    if (authCsrfOpt.isEmpty()) {
      return false;
    }
    this.csrfToken = authCsrfOpt.get();
    return true;
  }

  Optional<String> findWritableProject() {
    String payload =
        "{\"query\":\"query { projects(first: 10) { nodes { fullPath userPermissions {"
            + " createPipeline } } } }\"}";
    Optional<JsonObject> rootOpt = postJsonObject("/api/graphql", payload);
    if (rootOpt.isEmpty()) {
      return Optional.empty();
    }
    Optional<JsonArray> nodesOpt =
        getJsonObject(rootOpt.get(), "data")
            .flatMap(data -> getJsonObject(data, "projects"))
            .flatMap(projects -> getJsonArray(projects, "nodes"));
    if (nodesOpt.isEmpty()) {
      return Optional.empty();
    }
    for (JsonElement el : nodesOpt.get()) {
      if (!el.isJsonObject()) {
        continue;
      }
      JsonObject node = el.getAsJsonObject();
      String fullPath = getStringField(node, "fullPath");
      boolean canCreate =
          getJsonObject(node, "userPermissions")
              .map(perms -> getBooleanField(perms, "createPipeline"))
              .orElse(false);
      if (canCreate && isValidRelativePath(fullPath)) {
        return Optional.of(fullPath);
      }
    }
    return Optional.empty();
  }

  Optional<String> createEphemeralProject(String projSlug) {
    String mePayload =
        "{\"query\":\"query { currentUser { username namespace { id fullPath } } }\"}";
    Optional<JsonObject> nsOpt =
        postJsonObject("/api/graphql", mePayload)
            .flatMap(root -> getJsonObject(root, "data"))
            .flatMap(data -> getJsonObject(data, "currentUser"))
            .flatMap(user -> getJsonObject(user, "namespace"));
    if (nsOpt.isEmpty()) {
      return Optional.empty();
    }
    String nsGid = getStringField(nsOpt.get(), "id");
    String nsFullPath = getStringField(nsOpt.get(), "fullPath");
    int slashIdx = nsGid.lastIndexOf('/');
    if (slashIdx < 0 || slashIdx + 1 >= nsGid.length() || !isValidRelativePath(nsFullPath)) {
      return Optional.empty();
    }
    String nsId = nsGid.substring(slashIdx + 1);

    String formToken = csrfToken;
    Optional<HttpResponse> newProjPage = get("/projects/new");
    if (newProjPage.isPresent() && newProjPage.get().status() == HttpStatus.OK) {
      formToken =
          extractFormToken(newProjPage.get().bodyString().orElse(""), "/projects")
              .orElse(formToken);
    }

    Map<String, String> projForm = new LinkedHashMap<>();
    projForm.put("authenticity_token", formToken);
    projForm.put("project[name]", projSlug);
    projForm.put("project[path]", projSlug);
    projForm.put("project[namespace_id]", nsId);
    projForm.put("project[visibility_level]", "0");
    projForm.put("project[initialize_with_readme]", "false");

    String projectPath = nsFullPath + "/" + projSlug;
    Optional<HttpResponse> createResp = postForm("/projects", projForm);
    if (createResp.isEmpty() || !isRedirectToPathSuffix(createResp.get(), "/" + projectPath)) {
      return Optional.empty();
    }
    return Optional.of(projectPath);
  }

  void deleteProject(String projectPath) {
    Map<String, String> delForm = new LinkedHashMap<>();
    delForm.put("_method", "delete");
    delForm.put("authenticity_token", csrfToken);
    Optional<HttpResponse> resp = postForm("/" + projectPath, delForm);
    if (resp.isEmpty()) {
      logger.atWarning().log(
          "Ephemeral project cleanup POST failed for %s",
          projectPath); // NOMUTANTS -- diagnostic logging
      return;
    }
    if (!isCleanupSuccessStatus(resp.get(), "/users/sign_in")) { // NOMUTANTS -- diagnostic logging
      logger.atWarning().log(
          "Ephemeral project cleanup POST returned HTTP %d for %s",
          resp.get().status().code(), projectPath); // NOMUTANTS -- diagnostic logging
    }
  }

  void deleteSelfRegisteredUser(String username, String password) {
    Optional<HttpResponse> acctResp = get("/-/profile/account");
    if (acctResp.isEmpty()) {
      logger.atWarning().log(
          "Ephemeral user cleanup GET /-/profile/account failed for %s",
          username); // NOMUTANTS -- diagnostic logging
      return;
    }
    if (acctResp.get().status() != HttpStatus.OK) {
      logger.atWarning().log(
          "Ephemeral user cleanup GET /-/profile/account returned HTTP %d for %s",
          acctResp.get().status().code(), username); // NOMUTANTS -- diagnostic logging
      return;
    }
    Optional<String> tokenOpt =
        extractFormToken(acctResp.get().bodyString().orElse(""), "/users");
    if (tokenOpt.isEmpty()) {
      logger.atWarning().log(
          "Ephemeral user cleanup could not find /users form token for %s",
          username); // NOMUTANTS -- diagnostic logging
      return;
    }
    Map<String, String> delForm = new LinkedHashMap<>();
    delForm.put("_method", "delete");
    delForm.put("authenticity_token", tokenOpt.get());
    delForm.put("password", password);
    delForm.put("username", username);
    Optional<HttpResponse> delResp = postForm("/users", delForm);
    if (delResp.isEmpty()) {
      logger.atWarning().log(
          "Ephemeral user cleanup POST /users failed for %s",
          username); // NOMUTANTS -- diagnostic logging
      return;
    }
    // Successful Devise RegistrationsController#destroy signs the deleted user out and redirects
    // (HTTP 303/302) to /users/sign_in; validation failure redirects back to /-/profile/account.
    boolean deleted =
        isCleanupSuccessStatus(delResp.get(), "/-/profile/account"); // NOMUTANTS -- logging
    if (!deleted) { // NOMUTANTS -- diagnostic logging
      logger.atWarning().log(
          "Ephemeral user cleanup POST /users returned HTTP %d for %s",
          delResp.get().status().code(), username); // NOMUTANTS -- diagnostic logging
    }
  }

  Optional<String> verifyDifferentialCiLint(String projectPath) {
    // Step 1: Benign control regex must compile validly and emit job tsunami_check.
    Optional<JsonObject> benignJson =
        postCiLint(projectPath, Cve202697229Detector.BENIGN_CI_YAML);
    if (benignJson.isEmpty() || !isValidBenignCiLintResponse(benignJson.get())) {
      return Optional.empty();
    }

    // Step 2: 64-byte absent-operator quantifier overflow probe.
    Optional<JsonObject> probeJson =
        postCiLint(projectPath, Cve202697229Detector.OVERFLOW_PROBE_CI_YAML);
    if (probeJson.isEmpty()) {
      return Optional.empty();
    }
    JsonObject obj = probeJson.get();
    if (!hasExplicitFalseField(obj, "valid")) {
      return Optional.empty();
    }
    Optional<JsonArray> errorsOpt = getJsonArray(obj, "errors");
    if (errorsOpt.isEmpty()) {
      return Optional.empty();
    }
    for (JsonElement errEl : errorsOpt.get()) {
      if (!errEl.isJsonPrimitive()) {
        continue;
      }
      String msg = errEl.getAsString();
      String lower = Ascii.toLowerCase(msg);
      if (lower.contains("regexp is invalid") && lower.contains("undefined error code")) {
        return Optional.of(msg);
      }
    }
    return Optional.empty();
  }

  Optional<HttpResponse> get(String relPath) {
    return execute(relPath, HttpRequest::get, ImmutableMap.of());
  }

  Optional<HttpResponse> postForm(String relPath, Map<String, String> formFields) {
    String encoded =
        formFields.entrySet().stream()
            .map(
                e ->
                    URLEncoder.encode(e.getKey(), UTF_8)
                        + "="
                        + URLEncoder.encode(e.getValue(), UTF_8))
            .collect(joining("&"));
    return execute(
        relPath,
        url -> post(url).setRequestBody(ByteString.copyFromUtf8(encoded)),
        ImmutableMap.of("Content-Type", "application/x-www-form-urlencoded"));
  }

  private boolean hasGitLabSessionCookie() {
    for (String name : cookies.keySet()) {
      if (Ascii.toLowerCase(name).endsWith("_gitlab_session")) {
        return true;
      }
    }
    return false;
  }

  private Optional<JsonObject> postCiLint(String projectPath, String yamlContent) {
    JsonObject reqJson = new JsonObject();
    reqJson.addProperty("content", yamlContent);
    reqJson.addProperty("dry_run", false);
    return postStrictJsonObject("/" + projectPath + "/-/ci/lint", reqJson.toString());
  }

  private Optional<JsonObject> postJsonObject(String relPath, String jsonBody) {
    Optional<HttpResponse> respOpt = sendJson(relPath, jsonBody);
    if (respOpt.isEmpty() || respOpt.get().status() != HttpStatus.OK) {
      return Optional.empty();
    }
    return parseJsonObject(respOpt.get().bodyString().orElse(""));
  }

  private Optional<JsonObject> postStrictJsonObject(String relPath, String jsonBody) {
    Optional<HttpResponse> respOpt = sendJson(relPath, jsonBody);
    if (respOpt.isEmpty() || respOpt.get().status() != HttpStatus.OK) {
      return Optional.empty();
    }
    String contentType =
        Ascii.toLowerCase(respOpt.get().headers().get("Content-Type").orElse(""));
    if (!contentType.contains("application/json")) {
      return Optional.empty();
    }
    return parseJsonObject(respOpt.get().bodyString().orElse(""));
  }

  private Optional<HttpResponse> sendJson(String relPath, String jsonBody) {
    return execute(
        relPath,
        url -> post(url).setRequestBody(ByteString.copyFromUtf8(jsonBody)),
        ImmutableMap.of(
            "Content-Type", "application/json",
            "Accept", "application/json",
            "X-CSRF-Token", csrfToken));
  }

  // Builds headers and the HttpRequest inside the try block so IllegalArgumentException from
  // untrusted remote Set-Cookie/CSRF values or malformed URLs is contained to this request.
  private Optional<HttpResponse> execute(
      String relPath,
      Function<String, HttpRequest.Builder> requestBuilder,
      Map<String, String> extraHeaders) {
    String url = rootUrl + relPath;
    try {
      HttpHeaders.Builder headers = HttpHeaders.builder();
      extraHeaders.forEach(headers::addHeader);
      addCookieHeader(headers);
      HttpRequest req = requestBuilder.apply(url).setHeaders(headers.build()).build();
      HttpResponse resp = httpClient.send(req, networkService);
      for (String rawCookie : resp.headers().getAll("Set-Cookie")) {
        int semi = rawCookie.indexOf(';');
        String pair = semi >= 0 ? rawCookie.substring(0, semi) : rawCookie;
        int eq = pair.indexOf('=');
        if (eq > 0) {
          cookies.put(pair.substring(0, eq).trim(), pair.substring(eq + 1).trim());
        }
      }
      return Optional.of(resp);
    } catch (IOException | IllegalArgumentException e) {
      logger.atFine().withCause(e).log(
          "HTTP request failed for %s", url); // NOMUTANTS -- diagnostic logging
      return Optional.empty();
    }
  }

  private void addCookieHeader(HttpHeaders.Builder headers) {
    if (cookies.isEmpty()) {
      return;
    }
    String headerVal =
        cookies.entrySet().stream()
            .map(e -> e.getKey() + "=" + e.getValue())
            .collect(joining("; "));
    headers.addHeader("Cookie", headerVal);
  }

  private static boolean isRedirectToPathSuffix(HttpResponse resp, String expectedPathSuffix) {
    HttpStatus status = resp.status();
    if (status != HttpStatus.FOUND && status != HttpStatus.SEE_OTHER) {
      return false;
    }
    Optional<String> pathOpt = extractLocationPath(resp);
    if (pathOpt.isEmpty()) {
      return false;
    }
    String lowerPath = stripTrailingSlash(Ascii.toLowerCase(pathOpt.get()));
    return lowerPath.endsWith(Ascii.toLowerCase(expectedPathSuffix));
  }

  private static Optional<String> extractLocationPath(HttpResponse resp) {
    String location = resp.headers().get("Location").orElse("");
    if (location.isEmpty()) {
      return Optional.empty();
    }
    try {
      URI uri = new URI(location);
      if (!Strings.isNullOrEmpty(uri.getPath())) {
        return Optional.of(uri.getPath());
      }
    } catch (URISyntaxException e) {
      // Keep raw location string if relative or non-standard.
    }
    return Optional.of(location);
  }

  private static boolean isCleanupSuccessStatus(
      HttpResponse resp, String rejectedRedirectSuffix) {
    HttpStatus status = resp.status();
    if (status.isSuccess()) { // NOMUTANTS -- diagnostic logging
      return true;
    }
    if (status != HttpStatus.FOUND
        && status != HttpStatus.SEE_OTHER) { // NOMUTANTS -- diagnostic logging
      return false;
    }
    return extractLocationPath(resp) // NOMUTANTS -- diagnostic logging
        .map(path -> !stripTrailingSlash(Ascii.toLowerCase(path)).endsWith(rejectedRedirectSuffix))
        .orElse(true);
  }

  private static boolean hasGitLabHtmlMarkers(String body) {
    String lower = Ascii.toLowerCase(body);
    return lower.contains("window.gon={}")
        || (lower.contains("property=\"og:site_name\"") && lower.contains("content=\"gitlab\""))
        || lower.contains("data-page=\"sessions:new\"")
        || lower.contains("data-page=\"initial_setup:new\"");
  }

  private static boolean isValidBenignCiLintResponse(JsonObject obj) {
    if (!getBooleanField(obj, "valid")) {
      return false;
    }
    Optional<JsonArray> errorsOpt = getJsonArray(obj, "errors");
    if (errorsOpt.isEmpty() || !errorsOpt.get().isEmpty()) {
      return false;
    }
    Optional<JsonArray> jobsOpt = getJsonArray(obj, "jobs");
    if (jobsOpt.isEmpty()) {
      return false;
    }
    for (JsonElement jobEl : jobsOpt.get()) {
      if (jobEl.isJsonObject()
          && getStringField(jobEl.getAsJsonObject(), "name").equals(CI_JOB_NAME)) {
        return true;
      }
    }
    return false;
  }

  private static Optional<String> extractCsrfToken(String html) {
    Matcher m1 = META_CSRF_PATTERN_1.matcher(html);
    if (m1.find()) {
      return Optional.of(m1.group(1));
    }
    Matcher m2 = META_CSRF_PATTERN_2.matcher(html);
    if (m2.find()) {
      return Optional.of(m2.group(1));
    }
    return Optional.empty();
  }

  private static Optional<String> extractAuthenticityInputValue(String formInnerHtml) {
    Matcher inputMatcher = INPUT_TAG_PATTERN.matcher(formInnerHtml);
    while (inputMatcher.find()) {
      String inputTag = inputMatcher.group();
      if (INPUT_AUTH_NAME_PATTERN.matcher(inputTag).find()) {
        Matcher valMatcher = INPUT_VALUE_PATTERN.matcher(inputTag);
        if (valMatcher.find()) {
          return Optional.of(valMatcher.group(1));
        }
      }
    }
    return Optional.empty();
  }

  private static Optional<JsonObject> getJsonObject(JsonObject obj, String key) {
    if (obj.has(key) && obj.get(key).isJsonObject()) {
      return Optional.of(obj.getAsJsonObject(key));
    }
    return Optional.empty();
  }

  private static Optional<JsonArray> getJsonArray(JsonObject obj, String key) {
    if (obj.has(key) && obj.get(key).isJsonArray()) {
      return Optional.of(obj.getAsJsonArray(key));
    }
    return Optional.empty();
  }

  private static boolean getBooleanField(JsonObject obj, String key) {
    return obj.has(key)
        && obj.get(key).isJsonPrimitive()
        && obj.get(key).getAsJsonPrimitive().isBoolean()
        && obj.get(key).getAsBoolean();
  }

  private static boolean hasExplicitFalseField(JsonObject obj, String key) {
    return obj.has(key)
        && obj.get(key).isJsonPrimitive()
        && obj.get(key).getAsJsonPrimitive().isBoolean()
        && !obj.get(key).getAsBoolean();
  }

  private static String getStringField(JsonObject obj, String key) {
    if (obj.has(key) && obj.get(key).isJsonPrimitive()) {
      return obj.get(key).getAsString();
    }
    return "";
  }

  private static Optional<JsonObject> parseJsonObject(String raw) {
    try {
      JsonElement parsed = JsonParser.parseString(raw);
      if (parsed.isJsonObject()) {
        return Optional.of(parsed.getAsJsonObject());
      }
    } catch (JsonSyntaxException e) {
      logger.atFine().withCause(e).log(
          "Failed parsing JSON response"); // NOMUTANTS -- diagnostic logging
    }
    return Optional.empty();
  }
}
