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
import static com.google.common.collect.Comparators.min;
import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_16LE;

import com.google.common.annotations.VisibleForTesting;
import com.google.common.flogger.GoogleLogger;
import com.google.errorprone.annotations.CanIgnoreReturnValue;
import com.google.tsunami.common.net.socket.TsunamiSocketFactory;
import com.google.tsunami.plugins.detectors.credentials.genericweakcredentialdetector.clients.rdp.RdpNtlmCredSsp.AuthStatus;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.time.Duration;
import java.util.Optional;
import javax.inject.Inject;
import javax.net.ssl.SSLSocket;

/**
 * Pure-JDK RDP protocol client supporting X.224 negotiation, NLA/CredSSP (NTLMv2) credential
 * verification, and non-NLA TLS differential probing.
 */
public final class RdpCredentialClient {
  private static final GoogleLogger logger = GoogleLogger.forEnclosingClass();

  private static final Duration X224_PROBE_TIMEOUT = Duration.ofSeconds(3);
  private static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(6);
  private static final Duration DEFAULT_POST_ACTIVATION_DRAIN = Duration.ofMillis(1500);
  private static final Duration MAX_INT_MILLIS_DURATION = Duration.ofMillis(Integer.MAX_VALUE);
  private static final int MAX_TPKT_LENGTH = 65535;

  private static final int PROTOCOL_RDP = 0x00000000;
  private static final int PROTOCOL_SSL = 0x00000001;
  private static final int PROTOCOL_HYBRID = 0x00000002;
  private static final int PROTOCOL_HYBRID_EX = 0x00000008;

  private static final int RDP_NEG_REQ = 0x01;
  private static final int RDP_NEG_RSP = 0x02;
  private static final int RDP_NEG_FAILURE = 0x03;

  private static final int INFO_MOUSE = 0x00000001;
  private static final int INFO_DISABLECTRLALTDEL = 0x00000002;
  private static final int INFO_AUTOLOGON = 0x00000008;
  private static final int INFO_UNICODE = 0x00000010;
  private static final int INFO_MAXIMIZESHELL = 0x00000020;
  private static final int INFO_LOGONNOTIFY = 0x00000040;

  private static final int SEC_INFO_PKT = 0x0040;
  private static final int SEC_LICENSE_PKT = 0x0080;
  private static final int LICENSE_ERROR_ALERT = 0xff;

  private static final int PDU_TYPE_DEMAND_ACTIVE = 0x0001;
  private static final int PDU_TYPE_CONFIRM_ACTIVE = 0x0003;
  private static final int PDU_TYPE_DEACTIVATE_ALL = 0x0006;
  private static final int PDU_TYPE_DATA = 0x0007;

  private static final int PDU_TYPE2_UPDATE = 0x02;
  private static final int PDU_TYPE2_CONTROL = 0x14;
  private static final int PDU_TYPE2_SYNCHRONIZE = 0x1f;
  private static final int PDU_TYPE2_SAVE_SESSION_INFO = 0x26;
  private static final int PDU_TYPE2_FONT_LIST = 0x27;
  private static final int PDU_TYPE2_SET_ERROR_INFO = 0x2f;

  private static final int INFOTYPE_LOGON = 0x00000000;
  private static final int INFOTYPE_LOGON_LONG = 0x00000001;
  private static final int INFOTYPE_LOGON_PLAINNOTIFY = 0x00000002;
  private static final int INFOTYPE_LOGON_EXTENDED_INF = 0x00000003;

  private static final int LOGON_EX_AUTORECONNECTCOOKIE = 0x00000001;
  private static final int LOGON_EX_LOGONERRORS = 0x00000002;

  private final TsunamiSocketFactory socketFactory;
  private final Duration timeout;
  private final Duration postActivationDrainTimeout;

  /** Verified RDP authentication mode discovered during {@link #probe}. */
  public enum AuthMode {
    UNSUPPORTED,
    CREDSSP,
    CREDSSP_SPNEGO,
    TLS_INLINE,
    NO_AUTH
  }

  /** Outcome of a single RDP probe or credential authentication attempt. */
  public enum AttemptResult {
    SUCCESS,
    AUTH_FAILED,
    ACCOUNT_UNAVAILABLE,
    AUTH_UNSUPPORTED,
    NOT_RDP_SERVICE
  }

  /** Result of {@link #probe} combining the discovered {@link AuthMode}, status, and pinned IP. */
  public static final class ProbeOutcome {
    private final AuthMode mode;
    private final AttemptResult status;
    private final Optional<InetAddress> resolvedAddress;

    private ProbeOutcome(
        AuthMode mode, AttemptResult status, Optional<InetAddress> resolvedAddress) {
      this.mode = mode;
      this.status = status;
      this.resolvedAddress = resolvedAddress;
    }

    public AuthMode mode() {
      return mode;
    }

    public AttemptResult status() {
      return status;
    }

    public Optional<InetAddress> resolvedAddress() {
      return resolvedAddress;
    }

    public boolean isVerifiable() {
      return mode != AuthMode.UNSUPPORTED && status == AttemptResult.SUCCESS;
    }
  }

  @Inject
  RdpCredentialClient(TsunamiSocketFactory socketFactory) {
    this(socketFactory, DEFAULT_TIMEOUT, DEFAULT_POST_ACTIVATION_DRAIN);
  }

  @VisibleForTesting
  public RdpCredentialClient(TsunamiSocketFactory socketFactory, Duration timeout) {
    this(socketFactory, timeout, DEFAULT_POST_ACTIVATION_DRAIN);
  }

  @VisibleForTesting
  public RdpCredentialClient(
      TsunamiSocketFactory socketFactory, Duration timeout, Duration postActivationDrainTimeout) {
    this.socketFactory = checkNotNull(socketFactory);
    checkPositiveIntMillisTimeout(timeout, "timeout");
    checkPositiveIntMillisTimeout(postActivationDrainTimeout, "postActivationDrainTimeout");
    this.timeout = timeout;
    this.postActivationDrainTimeout = postActivationDrainTimeout;
  }

  private static void checkPositiveIntMillisTimeout(Duration value, String name) {
    checkNotNull(value);
    checkArgument(
        value.isPositive() && value.compareTo(MAX_INT_MILLIS_DURATION) <= 0,
        "%s must be positive and fit in int milliseconds: %s",
        name,
        value);
  }

  /**
   * Probes {@code host:port} with an invalid canary credential to verify whether the target speaks
   * RDP and supports deterministic credential or passwordless verification.
   */
  public ProbeOutcome probe(String host, int port, String canaryUser, String canaryPassword) {
    Duration x224Timeout = min(timeout, X224_PROBE_TIMEOUT);
    try (Socket rawSocket = socketFactory.createSocket(host, port, x224Timeout)) {
      Optional<InetAddress> pinnedAddress = Optional.ofNullable(rawSocket.getInetAddress());
      Optional<X224Negotiation> negOpt =
          x224Negotiate(rawSocket, x224Timeout, PROTOCOL_SSL | PROTOCOL_HYBRID);
      if (negOpt.isEmpty()) {
        return new ProbeOutcome(
            AuthMode.UNSUPPORTED, AttemptResult.NOT_RDP_SERVICE, Optional.empty());
      }
      rawSocket.setSoTimeout((int) timeout.toMillis());
      X224Negotiation neg = negOpt.get();
      if (neg.responseType == RDP_NEG_FAILURE) {
        return new ProbeOutcome(
            AuthMode.UNSUPPORTED, AttemptResult.AUTH_UNSUPPORTED, Optional.empty());
      }

      UserDomain ud = splitUserDomain(canaryUser);
      if (neg.selectedProtocol == PROTOCOL_HYBRID || neg.selectedProtocol == PROTOCOL_HYBRID_EX) {
        AuthStatus status;
        try (SSLSocket sslSocket = socketFactory.wrapWithSsl(rawSocket, host, port, true)) {
          status =
              RdpNtlmCredSsp.authenticateCredSsp(
                  sslSocket,
                  timeout,
                  host,
                  ud.user,
                  canaryPassword,
                  ud.domain,
                  /* spnegoInit= */ false);
        }
        return switch (status) {
          case SUCCESS ->
              new ProbeOutcome(
                  AuthMode.UNSUPPORTED, AttemptResult.AUTH_UNSUPPORTED, Optional.empty());
          case AUTH_FAILED, ACCOUNT_UNAVAILABLE ->
              new ProbeOutcome(AuthMode.CREDSSP, AttemptResult.SUCCESS, pinnedAddress);
          case AUTH_UNSUPPORTED, NOT_RDP_SERVICE ->
              probeSpnegoCredSspFallback(
                  host, pinnedAddress, port, ud.user, canaryPassword, ud.domain, status);
        };
      }

      if (neg.selectedProtocol == PROTOCOL_SSL) {
        try (SSLSocket sslSocket = socketFactory.wrapWithSsl(rawSocket, host, port, true)) {
          TlsExchangeOutcome outcome =
              runTlsExchange(
                  sslSocket,
                  timeout,
                  postActivationDrainTimeout,
                  ud.user,
                  canaryPassword,
                  ud.domain);
          return switch (outcome) {
            case SAVE_SESSION_INFO ->
                new ProbeOutcome(AuthMode.NO_AUTH, AttemptResult.SUCCESS, pinnedAddress);
            case REJECTED ->
                new ProbeOutcome(AuthMode.TLS_INLINE, AttemptResult.SUCCESS, pinnedAddress);
            case DESKTOP_ACTIVE, UNSUPPORTED ->
                new ProbeOutcome(
                    AuthMode.UNSUPPORTED, AttemptResult.AUTH_UNSUPPORTED, Optional.empty());
          };
        }
      }

      return new ProbeOutcome(
          AuthMode.UNSUPPORTED, AttemptResult.AUTH_UNSUPPORTED, Optional.empty());
    } catch (IOException e) {
      logger.atFine().withCause(e).log( // NOMUTANTS -- diagnostic logging
          "RDP probe failed.");
      return new ProbeOutcome(
          AuthMode.UNSUPPORTED, AttemptResult.NOT_RDP_SERVICE, Optional.empty());
    }
  }

  private ProbeOutcome probeSpnegoCredSspFallback(
      String host,
      Optional<InetAddress> resolvedAddress,
      int port,
      String user,
      String password,
      String domain,
      AuthStatus initialStatus) {
    AttemptResult fallbackFailure =
        initialStatus == AuthStatus.AUTH_UNSUPPORTED
            ? AttemptResult.AUTH_UNSUPPORTED
            : AttemptResult.NOT_RDP_SERVICE;
    try (Socket rawSocket = openSocket(resolvedAddress, host, port, timeout)) {
      Optional<X224Negotiation> negOpt =
          x224Negotiate(rawSocket, timeout, PROTOCOL_SSL | PROTOCOL_HYBRID);
      if (negOpt.isEmpty()) {
        return new ProbeOutcome(AuthMode.UNSUPPORTED, fallbackFailure, Optional.empty());
      }
      X224Negotiation neg = negOpt.get();
      if (neg.responseType == RDP_NEG_FAILURE
          || (neg.selectedProtocol != PROTOCOL_HYBRID
              && neg.selectedProtocol != PROTOCOL_HYBRID_EX)) {
        return new ProbeOutcome(
            AuthMode.UNSUPPORTED, AttemptResult.AUTH_UNSUPPORTED, Optional.empty());
      }
      try (SSLSocket sslSocket = socketFactory.wrapWithSsl(rawSocket, host, port, true)) {
        AuthStatus status =
            RdpNtlmCredSsp.authenticateCredSsp(
                sslSocket, timeout, host, user, password, domain, /* spnegoInit= */ true);
        return switch (status) {
          case AUTH_FAILED, ACCOUNT_UNAVAILABLE ->
              new ProbeOutcome(AuthMode.CREDSSP_SPNEGO, AttemptResult.SUCCESS, resolvedAddress);
          case SUCCESS, AUTH_UNSUPPORTED ->
              new ProbeOutcome(
                  AuthMode.UNSUPPORTED, AttemptResult.AUTH_UNSUPPORTED, Optional.empty());
          case NOT_RDP_SERVICE ->
              new ProbeOutcome(AuthMode.UNSUPPORTED, fallbackFailure, Optional.empty());
        };
      }
    } catch (IOException e) {
      return new ProbeOutcome(AuthMode.UNSUPPORTED, fallbackFailure, Optional.empty());
    }
  }

  /** Tests a single credential pair against {@code host:port} under the probed {@link AuthMode}. */
  public AttemptResult authenticate(
      String host, int port, AuthMode mode, String username, String password) {
    return authenticate(host, Optional.empty(), port, mode, username, password);
  }

  /**
   * Tests a single credential pair against {@code host:port} using a pinned {@link InetAddress} (if
   * present) while preserving {@code host} for TLS SNI and NTLMv2 SPN binding.
   */
  public AttemptResult authenticate(
      String host,
      Optional<InetAddress> resolvedAddress,
      int port,
      AuthMode mode,
      String username,
      String password) {
    if (mode == AuthMode.UNSUPPORTED) {
      return AttemptResult.AUTH_UNSUPPORTED;
    }
    try (Socket rawSocket = openSocket(resolvedAddress, host, port, timeout)) {
      Optional<X224Negotiation> negOpt =
          x224Negotiate(rawSocket, timeout, PROTOCOL_SSL | PROTOCOL_HYBRID);
      if (negOpt.isEmpty()) {
        return AttemptResult.NOT_RDP_SERVICE;
      }
      X224Negotiation neg = negOpt.get();
      if (neg.responseType == RDP_NEG_FAILURE) {
        return AttemptResult.AUTH_UNSUPPORTED;
      }

      UserDomain ud = splitUserDomain(username);
      return switch (mode) {
        case CREDSSP, CREDSSP_SPNEGO -> {
          if (neg.selectedProtocol != PROTOCOL_HYBRID
              && neg.selectedProtocol != PROTOCOL_HYBRID_EX) {
            yield AttemptResult.AUTH_UNSUPPORTED;
          }
          try (SSLSocket sslSocket = socketFactory.wrapWithSsl(rawSocket, host, port, true)) {
            AuthStatus status =
                RdpNtlmCredSsp.authenticateCredSsp(
                    sslSocket,
                    timeout,
                    host,
                    ud.user,
                    password,
                    ud.domain,
                    mode == AuthMode.CREDSSP_SPNEGO);
            yield switch (status) {
              case SUCCESS -> AttemptResult.SUCCESS;
              case AUTH_FAILED -> AttemptResult.AUTH_FAILED;
              case ACCOUNT_UNAVAILABLE -> AttemptResult.ACCOUNT_UNAVAILABLE;
              case AUTH_UNSUPPORTED -> AttemptResult.AUTH_UNSUPPORTED;
              case NOT_RDP_SERVICE -> AttemptResult.NOT_RDP_SERVICE;
            };
          }
        }
        case TLS_INLINE -> {
          if (neg.selectedProtocol != PROTOCOL_SSL) {
            yield AttemptResult.AUTH_UNSUPPORTED;
          }
          try (SSLSocket sslSocket = socketFactory.wrapWithSsl(rawSocket, host, port, true)) {
            TlsExchangeOutcome outcome =
                runTlsExchange(
                    sslSocket, timeout, postActivationDrainTimeout, ud.user, password, ud.domain);
            yield switch (outcome) {
              case DESKTOP_ACTIVE, SAVE_SESSION_INFO -> AttemptResult.SUCCESS;
              case REJECTED -> AttemptResult.AUTH_FAILED;
              case UNSUPPORTED -> AttemptResult.AUTH_UNSUPPORTED;
            };
          }
        }
        case NO_AUTH -> {
          if (neg.selectedProtocol != PROTOCOL_SSL) {
            yield AttemptResult.AUTH_UNSUPPORTED;
          }
          try (SSLSocket sslSocket = socketFactory.wrapWithSsl(rawSocket, host, port, true)) {
            TlsExchangeOutcome outcome =
                runTlsExchange(
                    sslSocket, timeout, postActivationDrainTimeout, ud.user, password, ud.domain);
            yield switch (outcome) {
              case SAVE_SESSION_INFO -> AttemptResult.SUCCESS;
              case REJECTED, DESKTOP_ACTIVE -> AttemptResult.AUTH_FAILED;
              case UNSUPPORTED -> AttemptResult.AUTH_UNSUPPORTED;
            };
          }
        }
        case UNSUPPORTED -> AttemptResult.AUTH_UNSUPPORTED;
      };
    } catch (IOException e) {
      logger.atFine().withCause(e).log( // NOMUTANTS -- diagnostic logging
          "RDP authentication failed.");
      return AttemptResult.NOT_RDP_SERVICE;
    }
  }

  private Socket openSocket(
      Optional<InetAddress> resolvedAddress, String host, int port, Duration socketTimeout)
      throws IOException {
    if (resolvedAddress.isPresent()) {
      return socketFactory.createSocket(resolvedAddress.get(), port, socketTimeout);
    }
    return socketFactory.createSocket(host, port, socketTimeout);
  }

  private static final class UserDomain {
    final String user;
    final String domain;

    UserDomain(String user, String domain) {
      this.user = user;
      this.domain = domain;
    }
  }

  private static UserDomain splitUserDomain(String username) {
    int slash = username.indexOf('\\');
    if (slash >= 0) {
      String rawDomain = username.substring(0, slash);
      String domain = rawDomain.equals(".") ? "" : rawDomain;
      return new UserDomain(username.substring(slash + 1), domain);
    }
    return new UserDomain(username, "");
  }

  private static final class X224Negotiation {
    final int responseType;
    final int selectedProtocol;

    X224Negotiation(int responseType, int selectedProtocol) {
      this.responseType = responseType;
      this.selectedProtocol = selectedProtocol;
    }
  }

  private static Optional<X224Negotiation> x224Negotiate(
      Socket socket, Duration negotiationTimeout, int requestedProtocols) throws IOException {
    byte[] cookie = "Cookie: mstshash=tsunami\r\n".getBytes(US_ASCII);
    ByteBuffer negReq = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
    negReq.put((byte) RDP_NEG_REQ).put((byte) 0).putShort((short) 8).putInt(requestedProtocols);

    int li = 6 + cookie.length + 8;
    ByteBuffer tpkt = ByteBuffer.allocate(4 + 1 + li).order(ByteOrder.BIG_ENDIAN);
    tpkt.put((byte) 0x03).put((byte) 0x00).putShort((short) (4 + 1 + li));
    tpkt.put((byte) li).put((byte) 0xe0).putShort((short) 0).putShort((short) 0).put((byte) 0);
    tpkt.put(cookie);
    tpkt.put(negReq.array());

    OutputStream out = socket.getOutputStream();
    out.write(tpkt.array());
    out.flush(); // NOMUTANTS -- defensive flush for buffered Socket streams

    RdpNtlmCredSsp.DeadlineInputStream in =
        new RdpNtlmCredSsp.DeadlineInputStream(socket, negotiationTimeout);
    byte[] body = readTpkt(in);
    if (body.length < 7 || (body[1] & 0xf0) != 0xd0 || (body[0] & 0xff) + 1 > body.length) {
      return Optional.empty();
    }
    if (body.length < 15) {
      return Optional.of(new X224Negotiation(RDP_NEG_RSP, PROTOCOL_RDP));
    }
    int negLen = (body[9] & 0xff) | ((body[10] & 0xff) << 8);
    int respType = body[7] & 0xff;
    int val = ByteBuffer.wrap(body, 11, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    if (negLen != 8 || (respType != RDP_NEG_RSP && respType != RDP_NEG_FAILURE)) {
      return Optional.empty();
    }
    return Optional.of(new X224Negotiation(respType, val));
  }

  @CanIgnoreReturnValue
  private static byte[] readTpkt(InputStream in) throws IOException {
    byte[] hdr = RdpNtlmCredSsp.readExact(in, 4);
    if ((hdr[0] & 0xff) != 0x03) {
      throw new IOException("Invalid TPKT version");
    }
    int pktLen = ((hdr[2] & 0xff) << 8) | (hdr[3] & 0xff);
    if (pktLen < 4 || pktLen > MAX_TPKT_LENGTH) {
      throw new IOException("Invalid TPKT length: " + pktLen);
    }
    return RdpNtlmCredSsp.readExact(in, pktLen - 4);
  }

  private static void writeTpkt(OutputStream out, byte[] x224Data) throws IOException {
    int totalLen = 7 + x224Data.length;
    ByteBuffer pkt = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN);
    pkt.put((byte) 0x03).put((byte) 0x00).putShort((short) totalLen);
    pkt.put((byte) 0x02).put((byte) 0xf0).put((byte) 0x80);
    pkt.put(x224Data);
    out.write(pkt.array());
    out.flush(); // NOMUTANTS -- defensive flush for buffered Socket streams
  }

  private static byte[] encodePerLength(int n) {
    if (n < 0x80) {
      return new byte[] {(byte) n};
    }
    return new byte[] {(byte) (0x80 | (n >> 8)), (byte) n};
  }

  private enum TlsExchangeOutcome {
    UNSUPPORTED,
    REJECTED,
    DESKTOP_ACTIVE,
    SAVE_SESSION_INFO
  }

  private enum SaveSessionOutcome {
    NONE,
    LOGON_SUCCESS,
    LOGON_REJECTED
  }

  private static TlsExchangeOutcome runTlsExchange(
      SSLSocket sslSocket,
      Duration exchangeTimeout,
      Duration postActivationDrainTimeout,
      String username,
      String password,
      String domain)
      throws IOException {
    RdpNtlmCredSsp.DeadlineInputStream in =
        new RdpNtlmCredSsp.DeadlineInputStream(sslSocket, exchangeTimeout);
    OutputStream out = sslSocket.getOutputStream();

    writeTpkt(out, buildMcsConnectInitial(PROTOCOL_SSL));
    byte[] cr = readTpkt(in);
    int ioChannel = findScNetIoChannel(cr);

    // Erect Domain Request + Attach User Request.
    writeTpkt(out, new byte[] {0x04, 0x01, 0x00, 0x01, 0x00});
    writeTpkt(out, new byte[] {0x28});
    byte[] auc = readTpkt(in);
    if (auc.length < 7) {
      return TlsExchangeOutcome.UNSUPPORTED;
    }
    int userId = (((auc[5] & 0xff) << 8) | (auc[6] & 0xff)) + 1001;

    for (int channel : new int[] {userId, ioChannel}) {
      ByteBuffer cj = ByteBuffer.allocate(5).order(ByteOrder.BIG_ENDIAN);
      cj.put((byte) 0x38).putShort((short) (userId - 1001)).putShort((short) channel);
      writeTpkt(out, cj.array());
      readTpkt(in);
    }

    sendMcsData(out, userId, ioChannel, buildClientInfoPdu(username, password, domain));

    int shareId = 0;
    boolean gotDemandActive = false;
    for (int i = 0; i < 6; i++) {
      byte[] body;
      try {
        body = readTpkt(in);
      } catch (SocketTimeoutException e) {
        return TlsExchangeOutcome.UNSUPPORTED;
      } catch (IOException e) {
        return TlsExchangeOutcome.REJECTED;
      }
      if (body.length >= 4 && (body[3] & 0xfc) == 0x20) {
        return TlsExchangeOutcome.REJECTED;
      }
      Optional<byte[]> rdpOpt = extractMcsIndicationPayload(body);
      if (rdpOpt.isEmpty() || rdpOpt.get().length < 6) {
        continue;
      }
      byte[] rdpData = rdpOpt.get();
      int flagsOrLen =
          ByteBuffer.wrap(rdpData, 0, 2).order(ByteOrder.LITTLE_ENDIAN).getShort() & 0xffff;
      int flagsHiOrType =
          ByteBuffer.wrap(rdpData, 2, 2).order(ByteOrder.LITTLE_ENDIAN).getShort() & 0xffff;
      if (flagsHiOrType == 0 && (flagsOrLen & SEC_LICENSE_PKT) != 0) {
        if ((rdpData[4] & 0xff) != LICENSE_ERROR_ALERT) {
          // Server initiated interactive RDPELE license exchange (e.g. xrdp); short-circuit.
          return TlsExchangeOutcome.UNSUPPORTED;
        }
        continue;
      }
      if ((flagsHiOrType & 0x000f) == PDU_TYPE_DEMAND_ACTIVE && rdpData.length >= 10) {
        shareId = ByteBuffer.wrap(rdpData, 6, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        gotDemandActive = true;
        break;
      }
    }
    if (!gotDemandActive) {
      return TlsExchangeOutcome.UNSUPPORTED;
    }

    try {
      sendMcsData(out, userId, ioChannel, buildConfirmActivePdu(userId, shareId));
      sendShareDataPdu(
          out,
          userId,
          ioChannel,
          shareId,
          PDU_TYPE2_SYNCHRONIZE,
          new byte[] {0x01, 0x00, (byte) 0xea, 0x03});
      sendShareDataPdu(
          out,
          userId,
          ioChannel,
          shareId,
          PDU_TYPE2_CONTROL,
          new byte[] {0x04, 0x00, 0, 0, 0, 0, 0, 0});
      sendShareDataPdu(
          out,
          userId,
          ioChannel,
          shareId,
          PDU_TYPE2_CONTROL,
          new byte[] {0x01, 0x00, 0, 0, 0, 0, 0, 0});
      sendShareDataPdu(
          out,
          userId,
          ioChannel,
          shareId,
          PDU_TYPE2_FONT_LIST,
          new byte[] {0, 0, 0, 0, 0x03, 0x00, 0x32, 0x00});
    } catch (IOException e) {
      return TlsExchangeOutcome.REJECTED;
    }

    boolean sawDesktopOutput = false;
    for (int i = 0; i < 12; i++) {
      int h0;
      try {
        h0 = in.read();
      } catch (SocketTimeoutException e) {
        return sawDesktopOutput
            ? TlsExchangeOutcome.DESKTOP_ACTIVE
            : TlsExchangeOutcome.UNSUPPORTED;
      } catch (IOException e) {
        return TlsExchangeOutcome.REJECTED;
      }
      if (h0 < 0) {
        return TlsExchangeOutcome.REJECTED;
      }

      if (h0 == 0x03) {
        byte[] body;
        try {
          byte[] rest = RdpNtlmCredSsp.readExact(in, 3);
          int pktLen = ((rest[1] & 0xff) << 8) | (rest[2] & 0xff);
          if (pktLen < 4 || pktLen > MAX_TPKT_LENGTH) {
            return TlsExchangeOutcome.UNSUPPORTED;
          }
          body = RdpNtlmCredSsp.readExact(in, pktLen - 4);
        } catch (SocketTimeoutException e) {
          return sawDesktopOutput
              ? TlsExchangeOutcome.DESKTOP_ACTIVE
              : TlsExchangeOutcome.UNSUPPORTED;
        } catch (IOException e) {
          return TlsExchangeOutcome.REJECTED;
        }
        if (body.length >= 4 && (body[3] & 0xfc) == 0x20) {
          return TlsExchangeOutcome.REJECTED;
        }
        Optional<byte[]> rdpOpt = extractMcsIndicationPayload(body);
        if (rdpOpt.isEmpty() || rdpOpt.get().length < 6) {
          continue;
        }
        byte[] rdpData = rdpOpt.get();
        int pduType =
            ByteBuffer.wrap(rdpData, 2, 2).order(ByteOrder.LITTLE_ENDIAN).getShort() & 0x000f;
        if (pduType == PDU_TYPE_DEACTIVATE_ALL) {
          return TlsExchangeOutcome.REJECTED;
        }
        if (pduType != PDU_TYPE_DATA || rdpData.length < 15) {
          continue;
        }
        int pduType2 = rdpData[14] & 0xff;
        if (pduType2 == PDU_TYPE2_SAVE_SESSION_INFO) {
          SaveSessionOutcome saveOutcome = classifySaveSessionInfo(rdpData);
          if (saveOutcome == SaveSessionOutcome.LOGON_SUCCESS) {
            return TlsExchangeOutcome.SAVE_SESSION_INFO;
          }
          if (saveOutcome == SaveSessionOutcome.LOGON_REJECTED) {
            return TlsExchangeOutcome.REJECTED;
          }
        }
        if (pduType2 == PDU_TYPE2_SET_ERROR_INFO
            && rdpData.length >= 22
            && ByteBuffer.wrap(rdpData, 18, 4).order(ByteOrder.LITTLE_ENDIAN).getInt() != 0) {
          return TlsExchangeOutcome.REJECTED;
        }
        if (pduType2 == PDU_TYPE2_UPDATE && !sawDesktopOutput) {
          sawDesktopOutput = true;
          in.capRemainingTimeout(postActivationDrainTimeout);
        }
        continue;
      }

      if ((h0 & 0x03) == 0x00) {
        // FastPath Output Update PDU; drain briefly for trailing SAVE_SESSION_INFO or error PDUs.
        try {
          int l1 = in.read();
          if (l1 < 0) {
            throw new EOFException();
          }
          int fpLen;
          int hdrLen;
          if ((l1 & 0x80) != 0) {
            int l2 = in.read();
            if (l2 < 0) {
              throw new EOFException();
            }
            fpLen = ((l1 & 0x7f) << 8) | l2;
            hdrLen = 3;
          } else {
            fpLen = l1;
            hdrLen = 2;
          }
          if (fpLen <= hdrLen) {
            return TlsExchangeOutcome.UNSUPPORTED;
          }
          RdpNtlmCredSsp.readExact(in, fpLen - hdrLen);
          if (!sawDesktopOutput) {
            sawDesktopOutput = true;
            in.capRemainingTimeout(postActivationDrainTimeout);
          }
          continue;
        } catch (SocketTimeoutException e) {
          return sawDesktopOutput
              ? TlsExchangeOutcome.DESKTOP_ACTIVE
              : TlsExchangeOutcome.UNSUPPORTED;
        } catch (IOException e) {
          return TlsExchangeOutcome.REJECTED;
        }
      }

      return TlsExchangeOutcome.UNSUPPORTED;
    }

    return sawDesktopOutput ? TlsExchangeOutcome.DESKTOP_ACTIVE : TlsExchangeOutcome.UNSUPPORTED;
  }

  private static int findScNetIoChannel(byte[] cr) {
    for (int i = 0; i + 8 <= cr.length; i++) {
      if ((cr[i] & 0xff) == 0x03 && (cr[i + 1] & 0xff) == 0x0c) {
        return ByteBuffer.wrap(cr, i + 4, 2).order(ByteOrder.LITTLE_ENDIAN).getShort() & 0xffff;
      }
    }
    return 1003;
  }

  private static Optional<byte[]> extractMcsIndicationPayload(byte[] tpktBody) {
    if (tpktBody.length < 10 || (tpktBody[3] & 0xff) != 0x68) {
      return Optional.empty();
    }
    int off = 9;
    if ((tpktBody[off] & 0x80) != 0) {
      off += 2;
    } else {
      off += 1;
    }
    if (off > tpktBody.length) {
      return Optional.empty();
    }
    byte[] out = new byte[tpktBody.length - off];
    System.arraycopy(tpktBody, off, out, 0, out.length);
    return Optional.of(out);
  }

  private static SaveSessionOutcome classifySaveSessionInfo(byte[] rdpData) {
    if (rdpData.length < 22) {
      return SaveSessionOutcome.NONE;
    }
    int infoType = ByteBuffer.wrap(rdpData, 18, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    if (infoType == INFOTYPE_LOGON
        || infoType == INFOTYPE_LOGON_LONG
        || infoType == INFOTYPE_LOGON_PLAINNOTIFY) {
      return SaveSessionOutcome.LOGON_SUCCESS;
    }
    if (infoType == INFOTYPE_LOGON_EXTENDED_INF) {
      if (rdpData.length < 28) {
        return SaveSessionOutcome.NONE;
      }
      int fieldsPresent = ByteBuffer.wrap(rdpData, 24, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
      if ((fieldsPresent & LOGON_EX_LOGONERRORS) != 0) {
        return SaveSessionOutcome.LOGON_REJECTED;
      }
      return fieldsPresent == LOGON_EX_AUTORECONNECTCOOKIE
          ? SaveSessionOutcome.LOGON_SUCCESS
          : SaveSessionOutcome.NONE;
    }
    return SaveSessionOutcome.NONE;
  }

  private static void sendMcsData(OutputStream out, int userId, int channelId, byte[] payload)
      throws IOException {
    byte[] perLen = encodePerLength(payload.length);
    ByteBuffer buf =
        ByteBuffer.allocate(6 + perLen.length + payload.length).order(ByteOrder.BIG_ENDIAN);
    buf.put((byte) 0x64)
        .putShort((short) (userId - 1001))
        .putShort((short) channelId)
        .put((byte) 0x70)
        .put(perLen)
        .put(payload);
    writeTpkt(out, buf.array());
  }

  private static void sendShareDataPdu(
      OutputStream out, int userId, int channelId, int shareId, int pduType2, byte[] data)
      throws IOException {
    int totalLen = 6 + 12 + data.length;
    ByteBuffer pdu = ByteBuffer.allocate(totalLen).order(ByteOrder.LITTLE_ENDIAN);
    pdu.putShort((short) totalLen)
        .putShort((short) (PDU_TYPE_DATA | (1 << 4)))
        .putShort((short) userId)
        .putInt(shareId)
        .put((byte) 0)
        .put((byte) 1)
        .putShort((short) (data.length + 4))
        .put((byte) pduType2)
        .put((byte) 0)
        .putShort((short) 0)
        .put(data);
    sendMcsData(out, userId, channelId, pdu.array());
  }

  private static byte[] buildMcsConnectInitial(int selectedProtocol) {
    byte[] clientName = new byte[32];
    byte[] rawName = "tsunami".getBytes(UTF_16LE);
    System.arraycopy(rawName, 0, clientName, 0, Math.min(rawName.length, 32));

    ByteBuffer csCore = ByteBuffer.allocate(216).order(ByteOrder.LITTLE_ENDIAN);
    csCore.putShort((short) 0xc001).putShort((short) 216);
    csCore.putInt(0x00080004);
    csCore.putShort((short) 800).putShort((short) 600);
    csCore.putShort((short) 0xca01).putShort((short) 0xaa03);
    csCore.putInt(0x0409).putInt(2600);
    csCore.put(clientName);
    csCore.putInt(4).putInt(0).putInt(12);
    csCore.put(new byte[64]);
    csCore.putShort((short) 0xca01).putShort((short) 1);
    csCore.putInt(0);
    csCore.putShort((short) 0x0018).putShort((short) 0x0007).putShort((short) 0x0001);
    csCore.put(new byte[64]);
    csCore.put((byte) 0).put((byte) 0);
    csCore.putInt(selectedProtocol);

    ByteBuffer userData = ByteBuffer.allocate(216 + 12 + 8).order(ByteOrder.LITTLE_ENDIAN);
    userData.put(csCore.array());
    userData.putShort((short) 0xc002).putShort((short) 12).putInt(0).putInt(0);
    userData.putShort((short) 0xc003).putShort((short) 8).putInt(0);
    byte[] udBytes = userData.array();

    ByteArrayOutputStream gccInner = new ByteArrayOutputStream();
    writeRaw(
        gccInner,
        new byte[] {0x00, 0x08, 0x00, 0x10, 0x00, 0x01, (byte) 0xc0, 0x00, 0x44, 0x75, 0x63, 0x61});
    writeRaw(gccInner, encodePerLength(udBytes.length));
    writeRaw(gccInner, udBytes);
    byte[] innerBytes = gccInner.toByteArray();

    ByteArrayOutputStream gccReq = new ByteArrayOutputStream();
    writeRaw(gccReq, new byte[] {0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01});
    writeRaw(gccReq, encodePerLength(innerBytes.length));
    writeRaw(gccReq, innerBytes);

    ByteArrayOutputStream mcsBody = new ByteArrayOutputStream();
    writeRaw(mcsBody, RdpNtlmCredSsp.derTlv(0x04, new byte[] {0x01}));
    writeRaw(mcsBody, RdpNtlmCredSsp.derTlv(0x04, new byte[] {0x01}));
    writeRaw(mcsBody, RdpNtlmCredSsp.derTlv(0x01, new byte[] {(byte) 0xff}));
    writeRaw(mcsBody, berDomainParams(34, 2, 0, 65535));
    writeRaw(mcsBody, berDomainParams(1, 1, 1, 1056));
    writeRaw(mcsBody, berDomainParams(65535, 64535, 65535, 65535));
    writeRaw(mcsBody, RdpNtlmCredSsp.derTlv(0x04, gccReq.toByteArray()));
    byte[] bodyBytes = mcsBody.toByteArray();

    byte[] lenBytes = RdpNtlmCredSsp.derEncodeLength(bodyBytes.length);
    byte[] out = new byte[2 + lenBytes.length + bodyBytes.length];
    out[0] = 0x7f;
    out[1] = 0x65;
    System.arraycopy(lenBytes, 0, out, 2, lenBytes.length);
    System.arraycopy(bodyBytes, 0, out, 2 + lenBytes.length, bodyBytes.length);
    return out;
  }

  private static byte[] berDomainParams(int maxCh, int maxUsers, int maxTok, int maxPdu) {
    ByteArrayOutputStream p = new ByteArrayOutputStream();
    writeRaw(p, RdpNtlmCredSsp.derInt(maxCh));
    writeRaw(p, RdpNtlmCredSsp.derInt(maxUsers));
    writeRaw(p, RdpNtlmCredSsp.derInt(maxTok));
    writeRaw(p, RdpNtlmCredSsp.derInt(1));
    writeRaw(p, RdpNtlmCredSsp.derInt(0));
    writeRaw(p, RdpNtlmCredSsp.derInt(1));
    writeRaw(p, RdpNtlmCredSsp.derInt(maxPdu));
    writeRaw(p, RdpNtlmCredSsp.derInt(2));
    return RdpNtlmCredSsp.derTlv(0x30, p.toByteArray());
  }

  private static byte[] buildClientInfoPdu(String username, String password, String domain) {
    byte[] domBytes = domain.getBytes(UTF_16LE);
    byte[] usrBytes = username.getBytes(UTF_16LE);
    byte[] pwdBytes = password.getBytes(UTF_16LE);

    int flags =
        INFO_MOUSE | INFO_DISABLECTRLALTDEL | INFO_UNICODE | INFO_MAXIMIZESHELL | INFO_LOGONNOTIFY;
    if (!username.isEmpty() || !password.isEmpty()) {
      flags |= INFO_AUTOLOGON;
    }

    byte[] clientAddr = "127.0.0.1\0".getBytes(UTF_16LE);
    byte[] clientDir = "\0".getBytes(UTF_16LE);

    int len =
        4
            + 18
            + domBytes.length
            + usrBytes.length
            + pwdBytes.length
            + 10
            + 4
            + clientAddr.length
            + 2
            + clientDir.length
            + 180;
    ByteBuffer buf = ByteBuffer.allocate(len).order(ByteOrder.LITTLE_ENDIAN);
    buf.putShort((short) SEC_INFO_PKT).putShort((short) 0);
    buf.putInt(0).putInt(flags);
    buf.putShort((short) domBytes.length)
        .putShort((short) usrBytes.length)
        .putShort((short) pwdBytes.length)
        .putShort((short) 0)
        .putShort((short) 0);
    buf.put(domBytes).putShort((short) 0);
    buf.put(usrBytes).putShort((short) 0);
    buf.put(pwdBytes).putShort((short) 0);
    buf.putShort((short) 0).putShort((short) 0);
    buf.putShort((short) 0x0002).putShort((short) clientAddr.length).put(clientAddr);
    buf.putShort((short) clientDir.length).put(clientDir);
    buf.put(new byte[172]);
    buf.putInt(0).putInt(0);
    return buf.array();
  }

  private static byte[] buildConfirmActivePdu(int userId, int shareId) {
    byte[] srcDesc = "MSTSC\0".getBytes(US_ASCII);

    ByteBuffer capGeneral = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
    capGeneral
        .putShort((short) 0x0001)
        .putShort((short) 24)
        .putShort((short) 1)
        .putShort((short) 3)
        .putShort((short) 0x0200)
        .putShort((short) 0)
        .putShort((short) 0)
        .putShort((short) 0x0001) // FASTPATH_OUTPUT_SUPPORTED
        .putShort((short) 0)
        .putShort((short) 0)
        .putShort((short) 0)
        .put((byte) 0)
        .put((byte) 0);

    ByteBuffer capBitmap = ByteBuffer.allocate(28).order(ByteOrder.LITTLE_ENDIAN);
    capBitmap
        .putShort((short) 0x0002)
        .putShort((short) 28)
        .putShort((short) 16)
        .putShort((short) 1)
        .putShort((short) 1)
        .putShort((short) 1)
        .putShort((short) 800)
        .putShort((short) 600)
        .putShort((short) 0)
        .putShort((short) 1)
        .putShort((short) 1)
        .put((byte) 0)
        .put((byte) 0)
        .putShort((short) 1)
        .putShort((short) 0);

    int capsLen = 4 + 24 + 28;
    int bodyLen = 10 + srcDesc.length + capsLen;
    int totalLen = 6 + bodyLen;
    ByteBuffer pdu = ByteBuffer.allocate(totalLen).order(ByteOrder.LITTLE_ENDIAN);
    pdu.putShort((short) totalLen)
        .putShort((short) (PDU_TYPE_CONFIRM_ACTIVE | (1 << 4)))
        .putShort((short) userId)
        .putInt(shareId)
        .putShort((short) 0x03ea)
        .putShort((short) srcDesc.length)
        .putShort((short) capsLen)
        .put(srcDesc)
        .putShort((short) 2)
        .putShort((short) 0)
        .put(capGeneral.array())
        .put(capBitmap.array());
    return pdu.array();
  }

  private static void writeRaw(ByteArrayOutputStream out, byte[] data) {
    out.write(data, 0, data.length);
  }
}
