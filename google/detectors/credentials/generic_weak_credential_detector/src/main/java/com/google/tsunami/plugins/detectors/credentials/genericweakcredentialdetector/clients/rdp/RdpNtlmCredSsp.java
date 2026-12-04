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
package com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.clients.rdp;

import static com.google.common.base.Preconditions.checkArgument;
import static com.google.common.base.Preconditions.checkNotNull;
import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_16LE;

import com.google.common.annotations.VisibleForTesting;
import com.google.common.base.Ascii;
import com.google.errorprone.annotations.CanIgnoreReturnValue;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.function.LongSupplier;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLSocket;

/**
 * Pure-JDK implementation of NTLMv2 (MS-NLMP) and CredSSP versions 2 through 6 (MS-CSSP) with
 * cryptographic Server-To-Client {@code pubKeyAuth} verification.
 */
final class RdpNtlmCredSsp {
  private static final int CREDSSP_CLIENT_VERSION = 6;
  private static final int MAX_DER_MESSAGE_BYTES = 65536;

  private static final int SPNEGO_NEG_STATE_ACCEPT_COMPLETED = 0;
  private static final int SPNEGO_NEG_STATE_REJECT = 2;
  private static final int SPNEGO_NEG_STATE_REQUEST_MIC = 3;

  private static final int NTLM_NEGOTIATE_UNICODE = 0x00000001;
  private static final int NTLM_REQUEST_TARGET = 0x00000004;
  private static final int NTLM_NEGOTIATE_SIGN = 0x00000010;
  private static final int NTLM_NEGOTIATE_SEAL = 0x00000020;
  private static final int NTLM_NEGOTIATE_NTLM = 0x00000200;
  private static final int NTLM_NEGOTIATE_ALWAYS_SIGN = 0x00008000;
  private static final int NTLM_NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000;
  private static final int NTLM_NEGOTIATE_VERSION = 0x02000000;
  private static final int NTLM_NEGOTIATE_128 = 0x20000000;
  private static final int NTLM_NEGOTIATE_KEY_EXCH = 0x40000000;
  private static final int NTLM_NEGOTIATE_56 = 0x80000000;

  private static final int AV_ID_EOL = 0x0000;
  private static final int AV_ID_FLAGS = 0x0006;
  private static final int AV_ID_TIMESTAMP = 0x0007;
  private static final int AV_ID_TARGET_NAME = 0x0009;
  private static final int AV_ID_CHANNEL_BINDINGS = 0x000a;
  private static final int AV_FLAG_MIC_PRESENT = 0x00000002;
  private static final long FILETIME_EPOCH_OFFSET_SEC = 11644473600L;

  private static final byte[] spnegoOid =
      new byte[] {0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02};
  private static final byte[] ntlmsspOid =
      new byte[] {0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, (byte) 0x82, 0x37, 0x02, 0x02, 0x0a};
  private static final byte[] spnegoMechTypesDer = derTlv(0x30, ntlmsspOid);
  private static final byte[] tlsServerEndPointPrefix = "tls-server-end-point:".getBytes(US_ASCII);

  private static final int NTSTATUS_ACCOUNT_RESTRICTION = 0xc000006e;
  private static final int NTSTATUS_PASSWORD_EXPIRED = 0xc0000071;
  private static final int NTSTATUS_ACCOUNT_DISABLED = 0xc0000072;
  private static final int NTSTATUS_ACCOUNT_EXPIRED = 0xc0000193;
  private static final int NTSTATUS_PASSWORD_MUST_CHANGE = 0xc0000224;
  private static final int NTSTATUS_ACCOUNT_LOCKED_OUT = 0xc0000234;

  private static final byte[] ntlmSignature = "NTLMSSP\0".getBytes(US_ASCII);
  // NOMUTANTS -- informational MS-NLMP client OS version metadata
  private static final byte[] ntlmVersion = new byte[] {10, 0, 0x61, 0x4a, 0, 0, 0, 15};
  private static final byte[] clientSignMagic =
      "session key to client-to-server signing key magic constant\0".getBytes(US_ASCII);
  private static final byte[] serverSignMagic =
      "session key to server-to-client signing key magic constant\0".getBytes(US_ASCII);
  private static final byte[] clientSealMagic =
      "session key to client-to-server sealing key magic constant\0".getBytes(US_ASCII);
  private static final byte[] serverSealMagic =
      "session key to server-to-client sealing key magic constant\0".getBytes(US_ASCII);
  private static final byte[] credsspC2sMagic =
      "CredSSP Client-To-Server Binding Hash\0".getBytes(US_ASCII);
  private static final byte[] credsspS2cMagic =
      "CredSSP Server-To-Client Binding Hash\0".getBytes(US_ASCII);

  private static final SecureRandom secureRandom = new SecureRandom();

  private RdpNtlmCredSsp() {}

  enum AuthStatus {
    SUCCESS,
    AUTH_FAILED,
    ACCOUNT_UNAVAILABLE,
    AUTH_UNSUPPORTED,
    NOT_RDP_SERVICE
  }

  static AuthStatus authenticateCredSsp(
      SSLSocket sslSocket,
      String targetHost,
      String username,
      String password,
      String domain,
      boolean spnegoInit)
      throws IOException {
    return authenticateCredSsp(
        sslSocket, Duration.ofSeconds(6), targetHost, username, password, domain, spnegoInit);
  }

  static AuthStatus authenticateCredSsp(
      SSLSocket sslSocket,
      Duration timeout,
      String targetHost,
      String username,
      String password,
      String domain,
      boolean spnegoInit)
      throws IOException {
    Certificate[] certs = sslSocket.getSession().getPeerCertificates();
    if (certs == null || certs.length == 0) {
      return AuthStatus.NOT_RDP_SERVICE;
    }
    byte[] certDer;
    byte[] serverPubKey;
    try {
      certDer = certs[0].getEncoded();
      serverPubKey = extractSubjectPublicKey(certDer);
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      return AuthStatus.NOT_RDP_SERVICE;
    }
    byte[] channelBindingsHash = computeTlsChannelBindingsHash(certs[0], certDer);

    DeadlineInputStream in = new DeadlineInputStream(sslSocket, timeout);
    OutputStream out = sslSocket.getOutputStream();

    // Step 1: Send TSRequest with NTLM NEGOTIATE (raw or SPNEGO NegTokenInit).
    byte[] negMsg = buildNtlmNegotiate();
    byte[] step1Token = spnegoInit ? wrapSpnegoNegTokenInit(negMsg) : negMsg;
    out.write(buildTsRequest(CREDSSP_CLIENT_VERSION, step1Token, null, null));
    out.flush(); // NOMUTANTS -- defensive flush for buffered SSLSocket streams

    // Step 2: Receive TSRequest with NTLM CHALLENGE (raw or SPNEGO NegTokenResp).
    byte[] rawResp1;
    try {
      rawResp1 = readDerMessage(in);
    } catch (IOException e) {
      return AuthStatus.NOT_RDP_SERVICE;
    }
    Optional<TsRequest> parsed1 = parseTsRequest(rawResp1);
    if (parsed1.isEmpty()) {
      return AuthStatus.NOT_RDP_SERVICE;
    }
    TsRequest resp1 = parsed1.get();
    if (resp1.hasErrorCode) {
      return AuthStatus.AUTH_UNSUPPORTED;
    }
    if (resp1.negoToken == null || resp1.negoToken.length == 0) {
      return AuthStatus.AUTH_UNSUPPORTED;
    }

    Optional<ExtractedNtlmToken> extractedOpt = extractNtlmFromNegoToken(resp1.negoToken);
    if (extractedOpt.isEmpty()) {
      return AuthStatus.AUTH_UNSUPPORTED;
    }
    ExtractedNtlmToken extracted = extractedOpt.get();

    int serverVersion = resp1.version > 0 ? resp1.version : 2;
    int effVersion = Math.min(CREDSSP_CLIENT_VERSION, serverVersion);

    Optional<NtlmAuthResult> authResultOpt =
        buildNtlmAuthenticate(
            negMsg,
            extracted.ntlmBytes,
            username,
            password,
            domain,
            targetHost,
            channelBindingsHash);
    if (authResultOpt.isEmpty()) {
      return AuthStatus.AUTH_UNSUPPORTED;
    }
    NtlmAuthResult authResult = authResultOpt.get();

    // Build SPNEGO response token first: if mechListMIC is required, sign the DER MechTypeList and
    // reset NTLM RC4 sealing state per MS-SPNG 3.3.5.1 before sealing pubKeyAuth at seqNum = 0.
    byte[] step3Token;
    if (spnegoInit || extracted.spnegoWrapped) {
      byte[] mechListMic = null;
      if (extracted.negState == SPNEGO_NEG_STATE_REQUEST_MIC
          || (extracted.supportedMechTlv != null
              && !Arrays.equals(extracted.supportedMechTlv, ntlmsspOid))) {
        mechListMic = authResult.session.makeGssMic(0, spnegoMechTypesDer);
        authResult.session.resetClientSeal();
      }
      step3Token = wrapSpnegoNegTokenResp(authResult.authMessage, mechListMic);
    } else {
      step3Token = authResult.authMessage;
    }

    // Step 3: Send NTLM AUTHENTICATE + sealed pubKeyAuth binding (always advertising v6).
    byte[] clientNonce = null;
    byte[] pubKeyAuth;
    if (effVersion >= 5) {
      clientNonce = new byte[32];
      secureRandom.nextBytes(clientNonce);
      byte[] c2sHash = sha256(credsspC2sMagic, clientNonce, serverPubKey);
      pubKeyAuth = authResult.session.seal(0, c2sHash);
    } else {
      pubKeyAuth = authResult.session.seal(0, serverPubKey);
    }

    try {
      out.write(buildTsRequest(CREDSSP_CLIENT_VERSION, step3Token, pubKeyAuth, clientNonce));
      out.flush(); // NOMUTANTS -- defensive flush for buffered SSLSocket streams
    } catch (IOException e) {
      return AuthStatus.NOT_RDP_SERVICE;
    }

    // Step 4: Verify server pubKeyAuth (handling optional SPNEGO accept-completed round-trip).
    byte[] rawResp2;
    try {
      rawResp2 = readDerMessage(in);
    } catch (SocketTimeoutException e) {
      return AuthStatus.NOT_RDP_SERVICE;
    } catch (IOException e) {
      // Standard CredSSP servers (including FreeRDP) close TLS on invalid NTLMv2 credentials.
      return AuthStatus.AUTH_FAILED;
    }
    Optional<TsRequest> parsed2 = parseTsRequest(rawResp2);
    if (parsed2.isEmpty()) {
      return AuthStatus.AUTH_FAILED;
    }
    TsRequest resp2 = parsed2.get();
    if (!resp2.hasErrorCode
        && resp2.pubKeyAuth == null
        && resp2.negoToken != null
        && isSpnegoAcceptCompleted(resp2.negoToken)) {
      try {
        out.write(buildTsRequest(CREDSSP_CLIENT_VERSION, null, pubKeyAuth, clientNonce));
        out.flush(); // NOMUTANTS -- defensive flush for buffered SSLSocket streams
        rawResp2 = readDerMessage(in);
      } catch (SocketTimeoutException e) {
        return AuthStatus.NOT_RDP_SERVICE;
      } catch (IOException e) {
        return AuthStatus.AUTH_FAILED;
      }
      parsed2 = parseTsRequest(rawResp2);
      if (parsed2.isEmpty()) {
        return AuthStatus.AUTH_FAILED;
      }
      resp2 = parsed2.get();
    }
    if (resp2.hasErrorCode) {
      return classifyNtStatus(resp2.errorCode);
    }
    if (resp2.pubKeyAuth == null || resp2.pubKeyAuth.length < 16) {
      return AuthStatus.AUTH_FAILED;
    }

    Optional<byte[]> decryptedOpt = authResult.session.verifyAndUnseal(0, resp2.pubKeyAuth);
    if (decryptedOpt.isEmpty()) {
      return AuthStatus.AUTH_FAILED;
    }
    byte[] expected;
    if (effVersion >= 5) {
      expected = sha256(credsspS2cMagic, clientNonce, serverPubKey);
    } else {
      expected = Arrays.copyOf(serverPubKey, serverPubKey.length);
      expected[0] = (byte) (expected[0] + 1);
    }
    return MessageDigest.isEqual(decryptedOpt.get(), expected)
        ? AuthStatus.SUCCESS
        : AuthStatus.AUTH_FAILED;
  }

  private static AuthStatus classifyNtStatus(int code) {
    return switch (code) {
      case NTSTATUS_ACCOUNT_LOCKED_OUT,
          NTSTATUS_ACCOUNT_DISABLED,
          NTSTATUS_ACCOUNT_EXPIRED,
          NTSTATUS_ACCOUNT_RESTRICTION,
          NTSTATUS_PASSWORD_EXPIRED,
          NTSTATUS_PASSWORD_MUST_CHANGE ->
          AuthStatus.ACCOUNT_UNAVAILABLE;
      default -> AuthStatus.AUTH_FAILED;
    };
  }

  @VisibleForTesting
  static byte[] md4(byte[] data) {
    long origBitLen = ((long) data.length) * 8L;
    int padLen = (56 - ((data.length + 1) % 64) + 64) % 64;
    byte[] msg = Arrays.copyOf(data, data.length + 1 + padLen + 8);
    msg[data.length] = (byte) 0x80;
    ByteBuffer.wrap(msg, msg.length - 8, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(origBitLen);

    int a = 0x67452301;
    int b = 0xefcdab89;
    int c = 0x98badcfe;
    int d = 0x10325476;

    int[] s1 = {3, 7, 11, 19};
    int[] s2 = {3, 5, 9, 13};
    int[] s3 = {3, 9, 11, 15};
    int[] order3 = {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15};

    int[] x = new int[16];
    for (int off = 0; off < msg.length; off += 64) {
      ByteBuffer block = ByteBuffer.wrap(msg, off, 64).order(ByteOrder.LITTLE_ENDIAN);
      for (int i = 0; i < 16; i++) {
        x[i] = block.getInt();
      }
      int aa = a;
      int bb = b;
      int cc = c;
      int dd = d;

      for (int k = 0; k < 16; k++) {
        int f = (b & c) | (~b & d);
        a = Integer.rotateLeft(a + f + x[k], s1[k % 4]);
        int tmp = d;
        d = c;
        c = b;
        b = a;
        a = tmp;
      }
      for (int k = 0; k < 16; k++) {
        int idx = (k % 4) * 4 + (k / 4);
        int g = (b & c) | (b & d) | (c & d);
        a = Integer.rotateLeft(a + g + x[idx] + 0x5a827999, s2[k % 4]);
        int tmp = d;
        d = c;
        c = b;
        b = a;
        a = tmp;
      }
      for (int k = 0; k < 16; k++) {
        int h = b ^ c ^ d;
        a = Integer.rotateLeft(a + h + x[order3[k]] + 0x6ed9eba1, s3[k % 4]);
        int tmp = d;
        d = c;
        c = b;
        b = a;
        a = tmp;
      }

      a += aa;
      b += bb;
      c += cc;
      d += dd;
    }

    ByteBuffer out = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
    out.putInt(a).putInt(b).putInt(c).putInt(d);
    return out.array();
  }

  static byte[] md5(byte[]... parts) {
    try {
      MessageDigest md = MessageDigest.getInstance("MD5");
      for (byte[] p : parts) {
        md.update(p);
      }
      return md.digest();
    } catch (GeneralSecurityException e) { // NOMUTANTS -- MD5 is guaranteed by standard JCA
      throw new IllegalStateException("MD5 unavailable", e);
    }
  }

  static byte[] digest(String algorithm, byte[]... parts) {
    try {
      MessageDigest md = MessageDigest.getInstance(algorithm);
      for (byte[] p : parts) {
        md.update(p);
      }
      return md.digest();
    } catch (GeneralSecurityException e) { // NOMUTANTS -- standard JCA digest algorithms
      throw new IllegalStateException(algorithm + " unavailable", e);
    }
  }

  @VisibleForTesting
  static byte[] computeTlsChannelBindingsHash(Certificate cert, byte[] certDer) {
    String hashAlg = "SHA-256";
    if (cert instanceof X509Certificate x509) {
      String sigAlg = Ascii.toUpperCase(x509.getSigAlgName());
      if (sigAlg.contains("SHA512") || sigAlg.contains("SHA-512")) {
        hashAlg = "SHA-512";
      } else if (sigAlg.contains("SHA384") || sigAlg.contains("SHA-384")) {
        hashAlg = "SHA-384";
      }
    }
    byte[] certHash = digest(hashAlg, certDer);
    int appDataLen = tlsServerEndPointPrefix.length + certHash.length;
    ByteBuffer gssHeader = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN);
    gssHeader.position(16);
    gssHeader.putInt(appDataLen);
    return md5(gssHeader.array(), tlsServerEndPointPrefix, certHash);
  }

  private static final class ExtractedNtlmToken {
    final byte[] ntlmBytes;
    final boolean spnegoWrapped;
    final int negState;
    final byte[] supportedMechTlv;

    ExtractedNtlmToken(
        byte[] ntlmBytes, boolean spnegoWrapped, int negState, byte[] supportedMechTlv) {
      this.ntlmBytes = ntlmBytes;
      this.spnegoWrapped = spnegoWrapped;
      this.negState = negState;
      this.supportedMechTlv = supportedMechTlv;
    }
  }

  @VisibleForTesting
  static byte[] wrapSpnegoNegTokenInit(byte[] ntlmNegotiate) {
    ByteArrayOutputStream seqBody = new ByteArrayOutputStream();
    writeBytes(seqBody, derTlv(0xa0, spnegoMechTypesDer));
    writeBytes(seqBody, derTlv(0xa2, derTlv(0x04, ntlmNegotiate)));
    ByteArrayOutputStream appBody = new ByteArrayOutputStream();
    writeBytes(appBody, spnegoOid);
    writeBytes(appBody, derTlv(0xa0, derTlv(0x30, seqBody.toByteArray())));
    return derTlv(0x60, appBody.toByteArray());
  }

  @VisibleForTesting
  static byte[] wrapSpnegoNegTokenResp(byte[] ntlmAuth, byte[] mechListMic) {
    ByteArrayOutputStream seqBody = new ByteArrayOutputStream();
    writeBytes(seqBody, derTlv(0xa2, derTlv(0x04, ntlmAuth)));
    if (mechListMic != null) {
      writeBytes(seqBody, derTlv(0xa3, derTlv(0x04, mechListMic)));
    }
    return derTlv(0xa1, derTlv(0x30, seqBody.toByteArray()));
  }

  private static Optional<ExtractedNtlmToken> extractNtlmFromNegoToken(byte[] raw) {
    if (startsWithNtlmSignature(raw)) {
      return Optional.of(new ExtractedNtlmToken(raw, false, -1, null));
    }
    if (raw.length > 0 && (raw[0] & 0xff) == 0xa1) {
      return parseSpnegoNegTokenResp(raw);
    }
    Optional<byte[]> inner = findNtlmOctetString(raw, 0);
    return inner.map(bytes -> new ExtractedNtlmToken(bytes, true, -1, null));
  }

  private static Optional<ExtractedNtlmToken> parseSpnegoNegTokenResp(byte[] raw) {
    try {
      DerElement outer = derReadTlv(raw, 0);
      DerElement seq = derReadTlv(outer.value, 0);
      if (seq.tag != 0x30) {
        return Optional.empty();
      }
      int negState = -1;
      byte[] supportedMechTlv = null;
      byte[] ntlmBytes = null;
      int off = 0;
      while (off < seq.value.length) {
        DerElement field = derReadTlv(seq.value, off);
        off = field.nextOffset;
        switch (field.tag) {
          case 0xa0 -> {
            DerElement en = derReadTlv(field.value, 0);
            if (en.tag != 0x0a || en.value.length != 1) {
              return Optional.empty();
            }
            negState = en.value[0] & 0xff;
            if (negState == SPNEGO_NEG_STATE_REJECT) {
              return Optional.empty();
            }
          }
          case 0xa1 -> {
            DerElement oid = derReadTlv(field.value, 0);
            if (oid.tag == 0x06) {
              supportedMechTlv = field.value;
            }
          }
          case 0xa2 -> {
            DerElement oct = derReadTlv(field.value, 0);
            if (oct.tag == 0x04 && startsWithNtlmSignature(oct.value)) {
              ntlmBytes = oct.value;
            }
          }
          default -> {}
        }
      }
      if (ntlmBytes == null) {
        return Optional.empty();
      }
      return Optional.of(new ExtractedNtlmToken(ntlmBytes, true, negState, supportedMechTlv));
    } catch (IllegalArgumentException e) {
      return Optional.empty();
    }
  }

  private static boolean isSpnegoAcceptCompleted(byte[] raw) {
    if (raw.length == 0 || (raw[0] & 0xff) != 0xa1) {
      return false;
    }
    try {
      DerElement outer = derReadTlv(raw, 0);
      DerElement seq = derReadTlv(outer.value, 0);
      if (seq.tag != 0x30) {
        return false;
      }
      int off = 0;
      while (off < seq.value.length) {
        DerElement field = derReadTlv(seq.value, off);
        off = field.nextOffset;
        if (field.tag == 0xa0) {
          DerElement en = derReadTlv(field.value, 0);
          return en.tag == 0x0a
              && en.value.length == 1
              && (en.value[0] & 0xff) == SPNEGO_NEG_STATE_ACCEPT_COMPLETED;
        }
      }
      return false;
    } catch (IllegalArgumentException e) {
      return false;
    }
  }

  private static boolean startsWithNtlmSignature(byte[] data) {
    if (data.length < ntlmSignature.length) {
      return false;
    }
    for (int i = 0; i < ntlmSignature.length; i++) {
      if (data[i] != ntlmSignature[i]) {
        return false;
      }
    }
    return true;
  }

  private static Optional<byte[]> findNtlmOctetString(byte[] data, int depth) {
    if (depth > 8) {
      return Optional.empty();
    }
    try {
      int off = 0;
      while (off < data.length) {
        DerElement el = derReadTlv(data, off);
        off = el.nextOffset;
        if (el.tag == 0x04 && startsWithNtlmSignature(el.value)) {
          return Optional.of(el.value);
        }
        if (el.tag == 0x60) {
          DerElement oid = derReadTlv(el.value, 0);
          if (oid.nextOffset < el.value.length) {
            byte[] rest = Arrays.copyOfRange(el.value, oid.nextOffset, el.value.length);
            Optional<byte[]> found = findNtlmOctetString(rest, depth + 1);
            if (found.isPresent()) {
              return found;
            }
          }
        } else if ((el.tag & 0x20) != 0) {
          Optional<byte[]> found = findNtlmOctetString(el.value, depth + 1);
          if (found.isPresent()) {
            return found;
          }
        }
      }
    } catch (IllegalArgumentException e) {
      return Optional.empty();
    }
    return Optional.empty();
  }

  static byte[] hmacMd5(byte[] key, byte[]... parts) {
    try {
      Mac mac = Mac.getInstance("HmacMD5");
      mac.init(new SecretKeySpec(key, "HmacMD5"));
      for (byte[] p : parts) {
        mac.update(p);
      }
      return mac.doFinal();
    } catch (GeneralSecurityException e) { // NOMUTANTS -- HmacMD5 is guaranteed by standard JCA
      throw new IllegalStateException("HmacMD5 unavailable", e);
    }
  }

  static final class Rc4Cipher {
    private final byte[] state = new byte[256];
    private int i;
    private int j;

    Rc4Cipher(byte[] key) {
      for (int idx = 0; idx < 256; idx++) {
        state[idx] = (byte) idx;
      }
      int k = 0;
      for (int idx = 0; idx < 256; idx++) {
        k = (k + (state[idx] & 0xff) + (key[idx % key.length] & 0xff)) & 0xff;
        byte tmp = state[idx];
        state[idx] = state[k];
        state[k] = tmp;
      }
    }

    byte[] xor(byte[] src) {
      byte[] dst = new byte[src.length];
      int x = i;
      int y = j;
      for (int idx = 0; idx < src.length; idx++) {
        x = (x + 1) & 0xff;
        y = (y + (state[x] & 0xff)) & 0xff;
        byte tmp = state[x];
        state[x] = state[y];
        state[y] = tmp;
        int ks = state[((state[x] & 0xff) + (state[y] & 0xff)) & 0xff] & 0xff;
        dst[idx] = (byte) (src[idx] ^ ks);
      }
      i = x;
      j = y;
      return dst;
    }
  }

  private static byte[] buildNtlmNegotiate() {
    int flags =
        NTLM_NEGOTIATE_UNICODE
            | NTLM_REQUEST_TARGET
            | NTLM_NEGOTIATE_SIGN
            | NTLM_NEGOTIATE_SEAL
            | NTLM_NEGOTIATE_NTLM
            | NTLM_NEGOTIATE_ALWAYS_SIGN
            | NTLM_NEGOTIATE_EXTENDED_SESSIONSECURITY
            | NTLM_NEGOTIATE_VERSION
            | NTLM_NEGOTIATE_128
            | NTLM_NEGOTIATE_KEY_EXCH
            | NTLM_NEGOTIATE_56;
    ByteBuffer buf = ByteBuffer.allocate(40).order(ByteOrder.LITTLE_ENDIAN);
    buf.put(ntlmSignature);
    buf.putInt(1);
    buf.putInt(flags);
    buf.put(new byte[16]);
    buf.put(ntlmVersion);
    return buf.array();
  }

  static final class NtlmSession {
    final byte[] clientSignKey;
    final byte[] serverSignKey;
    private final byte[] clientSealKey;
    Rc4Cipher clientSeal;
    final Rc4Cipher serverSeal;
    final boolean keyExch;

    NtlmSession(
        byte[] clientSignKey,
        byte[] serverSignKey,
        byte[] clientSealKey,
        Rc4Cipher serverSeal,
        boolean keyExch) {
      this.clientSignKey = clientSignKey;
      this.serverSignKey = serverSignKey;
      this.clientSealKey = clientSealKey;
      this.clientSeal = new Rc4Cipher(clientSealKey);
      this.serverSeal = serverSeal;
      this.keyExch = keyExch;
    }

    byte[] makeGssMic(int seqNum, byte[] message) {
      byte[] seqBytes =
          ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(seqNum).array();
      byte[] mac = hmacMd5(clientSignKey, seqBytes, message);
      byte[] checksum = Arrays.copyOf(mac, 8);
      if (keyExch) {
        checksum = clientSeal.xor(checksum);
      }
      ByteBuffer out = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
      out.putInt(1);
      out.put(checksum);
      out.put(seqBytes);
      return out.array();
    }

    void resetClientSeal() {
      this.clientSeal = new Rc4Cipher(clientSealKey);
    }

    byte[] seal(int seqNum, byte[] plaintext) {
      byte[] ciphertext = clientSeal.xor(plaintext);
      byte[] seqBytes =
          ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(seqNum).array();
      byte[] mac = hmacMd5(clientSignKey, seqBytes, plaintext);
      byte[] checksum = Arrays.copyOf(mac, 8);
      if (keyExch) {
        checksum = clientSeal.xor(checksum);
      }
      ByteBuffer out = ByteBuffer.allocate(16 + ciphertext.length).order(ByteOrder.LITTLE_ENDIAN);
      out.putInt(1);
      out.put(checksum);
      out.put(seqBytes);
      out.put(ciphertext);
      return out.array();
    }

    Optional<byte[]> verifyAndUnseal(int seqNum, byte[] sealed) {
      if (sealed.length < 16) {
        return Optional.empty();
      }
      byte[] sig = Arrays.copyOf(sealed, 16);
      byte[] ciphertext = Arrays.copyOfRange(sealed, 16, sealed.length);
      byte[] plaintext = serverSeal.xor(ciphertext);
      byte[] seqBytes =
          ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(seqNum).array();
      byte[] mac = hmacMd5(serverSignKey, seqBytes, plaintext);
      byte[] checksum = Arrays.copyOf(mac, 8);
      if (keyExch) {
        checksum = serverSeal.xor(checksum);
      }
      ByteBuffer expectedSig = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
      expectedSig.putInt(1);
      expectedSig.put(checksum);
      expectedSig.put(seqBytes);
      if (!MessageDigest.isEqual(sig, expectedSig.array())) {
        return Optional.empty();
      }
      return Optional.of(plaintext);
    }
  }

  static final class NtlmAuthResult {
    final byte[] authMessage;
    final NtlmSession session;

    NtlmAuthResult(byte[] authMessage, NtlmSession session) {
      this.authMessage = authMessage;
      this.session = session;
    }
  }

  private static final class AvPair {
    final int id;
    final byte[] value;

    AvPair(int id, byte[] value) {
      this.id = id;
      this.value = value;
    }
  }

  static byte[] sha256(byte[]... parts) {
    return digest("SHA-256", parts);
  }

  @VisibleForTesting
  static Optional<NtlmAuthResult> buildNtlmAuthenticate(
      byte[] negotiateMsg,
      byte[] challengeMsg,
      String username,
      String password,
      String domain,
      String targetHost,
      byte[] channelBindingsHash) {
    if (challengeMsg.length < 48) {
      return Optional.empty();
    }
    ByteBuffer chalBuf = ByteBuffer.wrap(challengeMsg).order(ByteOrder.LITTLE_ENDIAN);
    byte[] sig = new byte[8];
    chalBuf.get(sig);
    if (!Arrays.equals(sig, ntlmSignature) || chalBuf.getInt() != 2) {
      return Optional.empty();
    }
    int serverFlags = chalBuf.getInt(20);
    byte[] serverChallenge = Arrays.copyOfRange(challengeMsg, 24, 32);

    int tiLen = chalBuf.getShort(40) & 0xffff;
    int tiOff = chalBuf.getInt(44);
    byte[] targetInfo = new byte[0];
    if (tiLen > 0) {
      if (tiOff < 0 || (long) tiOff + tiLen > challengeMsg.length) {
        return Optional.empty();
      }
      targetInfo = Arrays.copyOfRange(challengeMsg, tiOff, tiOff + tiLen);
    }

    byte[] timestamp = null;
    boolean hasAvFlags = false;
    List<AvPair> pairs = new ArrayList<>();
    ByteBuffer tiBuf = ByteBuffer.wrap(targetInfo).order(ByteOrder.LITTLE_ENDIAN);
    while (tiBuf.remaining() >= 4) {
      int id = tiBuf.getShort() & 0xffff;
      int len = tiBuf.getShort() & 0xffff;
      if (len > tiBuf.remaining()) {
        break;
      }
      byte[] val = new byte[len];
      tiBuf.get(val);
      if (id == AV_ID_EOL) {
        break;
      }
      if (id == AV_ID_CHANNEL_BINDINGS || id == AV_ID_TARGET_NAME) {
        continue;
      }
      if (id == AV_ID_TIMESTAMP && len == 8) {
        timestamp = val;
      }
      if (id == AV_ID_FLAGS && len == 4) {
        hasAvFlags = true;
        int fl = ByteBuffer.wrap(val).order(ByteOrder.LITTLE_ENDIAN).getInt() | AV_FLAG_MIC_PRESENT;
        val = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(fl).array();
      }
      pairs.add(new AvPair(id, val));
    }
    if (!hasAvFlags) {
      pairs.add(
          new AvPair(
              AV_ID_FLAGS,
              ByteBuffer.allocate(4)
                  .order(ByteOrder.LITTLE_ENDIAN)
                  .putInt(AV_FLAG_MIC_PRESENT)
                  .array()));
    }
    if (timestamp == null) {
      long ft =
          InstantSource.system().instant().plusSeconds(FILETIME_EPOCH_OFFSET_SEC).getEpochSecond()
              * 10000000L;
      timestamp = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(ft).array();
      pairs.add(new AvPair(AV_ID_TIMESTAMP, timestamp));
    }
    if (!targetHost.isEmpty()) {
      pairs.add(new AvPair(AV_ID_TARGET_NAME, ("TERMSRV/" + targetHost).getBytes(UTF_16LE)));
    }
    if (channelBindingsHash != null && channelBindingsHash.length == 16) {
      pairs.add(new AvPair(AV_ID_CHANNEL_BINDINGS, channelBindingsHash));
    }

    long tiLenBytes = 4L;
    for (AvPair pair : pairs) {
      tiLenBytes += 4L + pair.value.length;
    }
    byte[] domBytes = domain.getBytes(UTF_16LE);
    byte[] usrBytes = username.getBytes(UTF_16LE);
    if (48L + tiLenBytes > 0xffff || domBytes.length > 0xffff || usrBytes.length > 0xffff) {
      return Optional.empty();
    }

    ByteArrayOutputStream encodedTi = new ByteArrayOutputStream();
    for (AvPair pair : pairs) {
      byte[] hdr =
          ByteBuffer.allocate(4)
              .order(ByteOrder.LITTLE_ENDIAN)
              .putShort((short) pair.id)
              .putShort((short) pair.value.length)
              .array();
      encodedTi.write(hdr, 0, hdr.length);
      encodedTi.write(pair.value, 0, pair.value.length);
    }
    encodedTi.write(new byte[4], 0, 4);
    byte[] tiBytes = encodedTi.toByteArray();

    byte[] ntHash = md4(password.getBytes(UTF_16LE));
    byte[] userDom = (username.toUpperCase(Locale.ROOT) + domain).getBytes(UTF_16LE);
    byte[] responseKeyNt = hmacMd5(ntHash, userDom);

    byte[] clientChallenge = new byte[8];
    secureRandom.nextBytes(clientChallenge);

    ByteBuffer tempBuf =
        ByteBuffer.allocate(28 + tiBytes.length + 4).order(ByteOrder.LITTLE_ENDIAN);
    tempBuf.put((byte) 0x01).put((byte) 0x01).put(new byte[6]);
    tempBuf.put(timestamp);
    tempBuf.put(clientChallenge);
    tempBuf.putInt(0);
    tempBuf.put(tiBytes);
    tempBuf.putInt(0);
    byte[] temp = tempBuf.array();

    byte[] ntProof = hmacMd5(responseKeyNt, serverChallenge, temp);
    byte[] ntResp = new byte[16 + temp.length];
    System.arraycopy(ntProof, 0, ntResp, 0, 16);
    System.arraycopy(temp, 0, ntResp, 16, temp.length);
    byte[] lmResp = new byte[24];

    byte[] sessionBaseKey = hmacMd5(responseKeyNt, ntProof);
    boolean keyExch = (serverFlags & NTLM_NEGOTIATE_KEY_EXCH) != 0;
    byte[] exportedSessionKey;
    byte[] encRandomKey;
    if (keyExch) {
      exportedSessionKey = new byte[16];
      secureRandom.nextBytes(exportedSessionKey);
      encRandomKey = new Rc4Cipher(sessionBaseKey).xor(exportedSessionKey);
    } else {
      exportedSessionKey = Arrays.copyOf(sessionBaseKey, sessionBaseKey.length);
      encRandomKey = new byte[0];
    }

    int authFlags =
        NTLM_NEGOTIATE_UNICODE
            | NTLM_NEGOTIATE_SIGN
            | NTLM_NEGOTIATE_SEAL
            | NTLM_NEGOTIATE_NTLM
            | NTLM_NEGOTIATE_ALWAYS_SIGN
            | NTLM_NEGOTIATE_EXTENDED_SESSIONSECURITY
            | NTLM_NEGOTIATE_VERSION
            | NTLM_NEGOTIATE_128
            | NTLM_NEGOTIATE_56;
    if (keyExch) {
      authFlags |= NTLM_NEGOTIATE_KEY_EXCH;
    }
    if ((serverFlags & NTLM_REQUEST_TARGET) != 0) {
      authFlags |= NTLM_REQUEST_TARGET;
    }

    byte[] wsBytes = "TSUNAMI".getBytes(UTF_16LE);

    int headerLen = 88;
    int totalLen =
        headerLen
            + lmResp.length
            + ntResp.length
            + domBytes.length
            + usrBytes.length
            + wsBytes.length
            + encRandomKey.length;
    ByteBuffer msg = ByteBuffer.allocate(totalLen).order(ByteOrder.LITTLE_ENDIAN);
    msg.put(ntlmSignature);
    msg.putInt(3);

    int off = headerLen;
    off = putSecBuf(msg, lmResp.length, off);
    off = putSecBuf(msg, ntResp.length, off);
    off = putSecBuf(msg, domBytes.length, off);
    off = putSecBuf(msg, usrBytes.length, off);
    off = putSecBuf(msg, wsBytes.length, off);
    putSecBuf(msg, encRandomKey.length, off);
    msg.putInt(authFlags);
    msg.put(ntlmVersion);
    msg.put(new byte[16]); // Zero MIC placeholder.
    msg.put(lmResp);
    msg.put(ntResp);
    msg.put(domBytes);
    msg.put(usrBytes);
    msg.put(wsBytes);
    msg.put(encRandomKey);

    byte[] authMsg = msg.array();
    byte[] mic = hmacMd5(exportedSessionKey, negotiateMsg, challengeMsg, authMsg);
    System.arraycopy(mic, 0, authMsg, 72, 16);

    byte[] cSign = md5(exportedSessionKey, clientSignMagic);
    byte[] sSign = md5(exportedSessionKey, serverSignMagic);
    byte[] cSeal = md5(exportedSessionKey, clientSealMagic);
    byte[] sSeal = md5(exportedSessionKey, serverSealMagic);
    NtlmSession session = new NtlmSession(cSign, sSign, cSeal, new Rc4Cipher(sSeal), keyExch);
    return Optional.of(new NtlmAuthResult(authMsg, session));
  }

  @CanIgnoreReturnValue
  private static int putSecBuf(ByteBuffer buf, int len, int offset) {
    buf.putShort((short) len);
    buf.putShort((short) len);
    buf.putInt(offset);
    return offset + len;
  }

  // --- Monotonic session deadline stream & ASN.1 DER helpers ---

  @VisibleForTesting
  static final class DeadlineInputStream extends FilterInputStream {
    private final Socket socket;
    private final LongSupplier nanoClock;
    private long deadlineNanos;

    DeadlineInputStream(Socket socket, Duration timeout) throws IOException {
      this(socket, timeout, System::nanoTime);
    }

    @VisibleForTesting
    DeadlineInputStream(Socket socket, Duration timeout, LongSupplier nanoClock)
        throws IOException {
      super(socket.getInputStream());
      this.socket = checkNotNull(socket);
      this.nanoClock = checkNotNull(nanoClock);
      this.deadlineNanos = this.nanoClock.getAsLong() + timeout.toNanos();
    }

    void capRemainingTimeout(Duration maxRemaining) throws IOException {
      deadlineNanos = Math.min(deadlineNanos, nanoClock.getAsLong() + maxRemaining.toNanos());
      applyRemainingTimeout();
    }

    private void applyRemainingTimeout() throws IOException {
      long remainingMillis = Duration.ofNanos(deadlineNanos - nanoClock.getAsLong()).toMillis();
      if (remainingMillis <= 0) {
        throw new SocketTimeoutException("RDP session deadline exceeded");
      }
      socket.setSoTimeout((int) Math.min(remainingMillis, Integer.MAX_VALUE));
    }

    @Override
    public int read() throws IOException {
      applyRemainingTimeout();
      return super.read();
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
      applyRemainingTimeout();
      return super.read(b, off, len);
    }
  }

  static byte[] derEncodeLength(int n) {
    if (n < 0x80) {
      return new byte[] {(byte) n};
    }
    if (n <= 0xff) {
      return new byte[] {(byte) 0x81, (byte) n};
    }
    if (n <= 0xffff) {
      return new byte[] {(byte) 0x82, (byte) (n >> 8), (byte) n};
    }
    if (n <= 0xffffff) {
      return new byte[] {(byte) 0x83, (byte) (n >> 16), (byte) (n >> 8), (byte) n};
    }
    return new byte[] {(byte) 0x84, (byte) (n >> 24), (byte) (n >> 16), (byte) (n >> 8), (byte) n};
  }

  static byte[] derTlv(int tag, byte[] value) {
    byte[] lenBytes = derEncodeLength(value.length);
    byte[] out = new byte[1 + lenBytes.length + value.length];
    out[0] = (byte) tag;
    System.arraycopy(lenBytes, 0, out, 1, lenBytes.length);
    System.arraycopy(value, 0, out, 1 + lenBytes.length, value.length);
    return out;
  }

  static byte[] derInt(int value) {
    if (value == 0) {
      return derTlv(0x02, new byte[] {0});
    }
    ByteArrayOutputStream rev = new ByteArrayOutputStream();
    for (int tmp = value; tmp > 0; tmp >>>= 8) {
      rev.write(tmp & 0xff);
    }
    byte[] little = rev.toByteArray();
    byte[] big = new byte[little.length];
    for (int i = 0; i < little.length; i++) {
      big[i] = little[little.length - 1 - i];
    }
    if ((big[0] & 0x80) != 0) {
      byte[] padded = new byte[big.length + 1];
      System.arraycopy(big, 0, padded, 1, big.length);
      big = padded;
    }
    return derTlv(0x02, big);
  }

  private static final class DerElement {
    final int tag;
    final byte[] value;
    final int nextOffset;

    DerElement(int tag, byte[] value, int nextOffset) {
      this.tag = tag;
      this.value = value;
      this.nextOffset = nextOffset;
    }
  }

  private static DerElement derReadTlv(byte[] data, int offset) {
    checkArgument(offset + 2 <= data.length, "Truncated DER header");
    int tag = data[offset] & 0xff;
    int l0 = data[offset + 1] & 0xff;
    offset += 2;
    int length;
    if (l0 < 0x80) {
      length = l0;
    } else {
      int nBytes = l0 & 0x7f;
      checkArgument(
          nBytes > 0 && nBytes <= 4 && offset + nBytes <= data.length,
          "Invalid DER length encoding");
      length = 0;
      for (int i = 0; i < nBytes; i++) {
        length = (length << 8) | (data[offset + i] & 0xff);
      }
      offset += nBytes;
    }
    checkArgument(length >= 0 && (long) offset + length <= data.length, "DER value out of bounds");
    return new DerElement(tag, Arrays.copyOfRange(data, offset, offset + length), offset + length);
  }

  @CanIgnoreReturnValue
  static byte[] readExact(InputStream in, int length) throws IOException {
    byte[] buf = new byte[length];
    int pos = 0;
    while (pos < length) {
      int read = in.read(buf, pos, length - pos);
      if (read < 0) {
        throw new EOFException("Unexpected EOF");
      }
      pos += read;
    }
    return buf;
  }

  @VisibleForTesting
  static byte[] readDerMessage(InputStream in) throws IOException {
    byte[] hdr = readExact(in, 2);
    if ((hdr[0] & 0xff) != 0x30) {
      throw new IOException(
          "Expected DER SEQUENCE tag 0x30, got 0x" + Integer.toHexString(hdr[0] & 0xff));
    }
    int l0 = hdr[1] & 0xff;
    int length;
    byte[] lenBytes;
    if (l0 < 0x80) {
      length = l0;
      lenBytes = new byte[] {hdr[1]};
    } else {
      int nBytes = l0 & 0x7f;
      if (nBytes == 0 || nBytes > 4) {
        throw new IOException("Invalid DER length prefix");
      }
      byte[] extra = readExact(in, nBytes);
      length = 0;
      for (byte b : extra) {
        length = (length << 8) | (b & 0xff);
      }
      lenBytes = new byte[1 + nBytes];
      lenBytes[0] = hdr[1];
      System.arraycopy(extra, 0, lenBytes, 1, nBytes);
    }
    if (length <= 0 || length > MAX_DER_MESSAGE_BYTES) {
      throw new IOException("DER payload exceeds maximum allowed size: " + length);
    }
    byte[] body = readExact(in, length);
    byte[] out = new byte[1 + lenBytes.length + body.length];
    out[0] = hdr[0];
    System.arraycopy(lenBytes, 0, out, 1, lenBytes.length);
    System.arraycopy(body, 0, out, 1 + lenBytes.length, body.length);
    return out;
  }

  @VisibleForTesting
  static byte[] extractSubjectPublicKey(byte[] certDer) {
    DerElement cert = derReadTlv(certDer, 0);
    if (cert.tag != 0x30) {
      throw new IllegalArgumentException("Invalid certificate SEQUENCE");
    }
    DerElement tbs = derReadTlv(cert.value, 0);
    if (tbs.tag != 0x30) {
      throw new IllegalArgumentException("Invalid tbsCertificate SEQUENCE");
    }
    int off = 0;
    DerElement first = derReadTlv(tbs.value, off);
    if (first.tag == 0xa0) {
      off = first.nextOffset;
    }
    for (int i = 0; i < 5; i++) {
      off = derReadTlv(tbs.value, off).nextOffset;
    }
    DerElement spki = derReadTlv(tbs.value, off);
    if (spki.tag != 0x30) {
      throw new IllegalArgumentException("Missing SubjectPublicKeyInfo");
    }
    int spkiOff = derReadTlv(spki.value, 0).nextOffset;
    DerElement bitString = derReadTlv(spki.value, spkiOff);
    if (bitString.tag != 0x03 || bitString.value.length < 2) {
      throw new IllegalArgumentException("Missing SubjectPublicKey BIT STRING");
    }
    return Arrays.copyOfRange(bitString.value, 1, bitString.value.length);
  }

  private static byte[] buildTsRequest(
      int version, byte[] negoToken, byte[] pubKeyAuth, byte[] clientNonce) {
    ByteArrayOutputStream fields = new ByteArrayOutputStream();
    writeBytes(fields, derTlv(0xa0, derInt(version)));
    if (negoToken != null) {
      byte[] negoItem = derTlv(0x30, derTlv(0xa0, derTlv(0x04, negoToken)));
      writeBytes(fields, derTlv(0xa1, derTlv(0x30, negoItem)));
    }
    if (pubKeyAuth != null) {
      writeBytes(fields, derTlv(0xa3, derTlv(0x04, pubKeyAuth)));
    }
    if (clientNonce != null) {
      writeBytes(fields, derTlv(0xa5, derTlv(0x04, clientNonce)));
    }
    return derTlv(0x30, fields.toByteArray());
  }

  private static void writeBytes(ByteArrayOutputStream out, byte[] data) {
    out.write(data, 0, data.length);
  }

  private static final class TsRequest {
    int version;
    byte[] negoToken;
    byte[] pubKeyAuth;
    boolean hasErrorCode;
    int errorCode;
  }

  private static Optional<TsRequest> parseTsRequest(byte[] data) {
    try {
      DerElement root = derReadTlv(data, 0);
      if (root.tag != 0x30) {
        return Optional.empty();
      }
      TsRequest req = new TsRequest();
      int off = 0;
      while (off < root.value.length) {
        DerElement field = derReadTlv(root.value, off);
        off = field.nextOffset;
        switch (field.tag) {
          case 0xa0 -> {
            DerElement iv = derReadTlv(field.value, 0);
            if (iv.tag != 0x02 || iv.value.length == 0) {
              return Optional.empty();
            }
            int ver = 0;
            for (byte b : iv.value) {
              ver = (ver << 8) | (b & 0xff);
            }
            req.version = ver;
          }
          case 0xa1 -> {
            DerElement seq = derReadTlv(field.value, 0);
            DerElement item = derReadTlv(seq.value, 0);
            DerElement ctx0 = derReadTlv(item.value, 0);
            DerElement oct = derReadTlv(ctx0.value, 0);
            if (oct.tag != 0x04) {
              return Optional.empty();
            }
            req.negoToken = oct.value;
          }
          case 0xa3 -> {
            DerElement oct = derReadTlv(field.value, 0);
            if (oct.tag != 0x04) {
              return Optional.empty();
            }
            req.pubKeyAuth = oct.value;
          }
          case 0xa4 -> {
            DerElement iv = derReadTlv(field.value, 0);
            if (iv.tag != 0x02 || iv.value.length == 0) {
              return Optional.empty();
            }
            int code = 0;
            for (byte b : iv.value) {
              code = (code << 8) | (b & 0xff);
            }
            req.hasErrorCode = true;
            req.errorCode = code;
          }
          default -> {
            // Ignore unrecognized optional TSRequest fields (such as clientNonce [5]).
          }
        }
      }
      return Optional.of(req);
    } catch (IllegalArgumentException e) {
      return Optional.empty();
    }
  }
}
