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

import static com.google.common.truth.Truth.assertThat;
import static com.google.tsunami.common.data.NetworkEndpointUtils.forIpAndPort;

import com.beust.jcommander.JCommander;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.inject.Binding;
import com.google.inject.Guice;
import com.google.inject.Injector;
import com.google.inject.Key;
import com.google.inject.TypeLiteral;
import com.google.tsunami.common.config.TsunamiConfig;
import com.google.tsunami.common.config.annotations.ConfigProperties;
import com.google.tsunami.common.net.http.HttpClientModule;
import com.google.tsunami.common.time.testing.FakeUtcClock;
import com.google.tsunami.common.time.testing.FakeUtcClockModule;
import com.google.tsunami.plugin.PluginManager;
import com.google.tsunami.plugin.PluginManager.PluginMatchingResult;
import com.google.tsunami.plugin.TsunamiPlugin;
import com.google.tsunami.plugin.VulnDetector;
import com.google.tsunami.plugin.payload.PayloadGeneratorModule;
import com.google.tsunami.plugins.detectors.rce.cve202697229.Annotations.EnableSelfRegistration;
import com.google.tsunami.proto.NetworkService;
import com.google.tsunami.proto.ReconnaissanceReport;
import com.google.tsunami.proto.TransportProtocol;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

/** Unit tests for {@link Cve202697229DetectorBootstrapModule}. */
@RunWith(JUnit4.class)
public final class Cve202697229DetectorBootstrapModuleTest {

  private final FakeUtcClock fakeUtcClock =
      FakeUtcClock.create().setNow(Instant.parse("2026-12-03T10:00:00.00Z"));

  @Test
  public void configurePlugin_registersCve202697229DetectorWithDefaultBinding() {
    Injector injector =
        Guice.createInjector(
            new FakeUtcClockModule(fakeUtcClock),
            new HttpClientModule.Builder().build(),
            new Cve202697229DetectorBootstrapModule());

    List<Binding<TsunamiPlugin>> bindings =
        injector.findBindingsByType(TypeLiteral.get(TsunamiPlugin.class));

    assertThat(bindings).hasSize(1);
    assertThat(bindings.get(0).getProvider().get()).isInstanceOf(Cve202697229Detector.class);
    assertThat(injector.getInstance(Key.get(Boolean.class, EnableSelfRegistration.class)))
        .isFalse();
  }

  @Test
  public void pluginManager_matchesWebServicesIncludingRadanHttpAndSkipsNonWebServices() {
    PluginManager pluginManager =
        Guice.createInjector(
                new FakeUtcClockModule(fakeUtcClock),
                new HttpClientModule.Builder().build(),
                new PayloadGeneratorModule(new SecureRandom()),
                new Cve202697229DetectorBootstrapModule())
            .getInstance(PluginManager.class);

    NetworkService httpSvc = newService("http", 8080);
    NetworkService httpsSvc = newService("https", 8443);
    NetworkService radanHttpSvc = newService("radan-http", 8088);
    NetworkService methodWebSvc =
        newService("unknown", 9090).toBuilder().addSupportedHttpMethods("GET").build();
    NetworkService sshSvc = newService("ssh", 22);

    ReconnaissanceReport reconReport =
        ReconnaissanceReport.newBuilder()
            .addAllNetworkServices(
                ImmutableList.of(httpSvc, httpsSvc, radanHttpSvc, methodWebSvc, sshSvc))
            .build();

    ImmutableList<PluginMatchingResult<VulnDetector>> matched =
        pluginManager.getVulnDetectors(reconReport);

    assertThat(matched).hasSize(1);
    assertThat(matched.get(0).tsunamiPlugin()).isInstanceOf(Cve202697229Detector.class);
    assertThat(matched.get(0).matchedServices())
        .containsExactly(httpSvc, httpsSvc, radanHttpSvc, methodWebSvc);
  }

  @Test
  public void provideEnableSelfRegistration_whenNeitherSet_returnsFalse() {
    Cve202697229DetectorBootstrapModule module = new Cve202697229DetectorBootstrapModule();
    assertThat(
            module.provideEnableSelfRegistration(
                new Cve202697229DetectorCliOptions(), new Cve202697229DetectorConfigs()))
        .isFalse();
  }

  @Test
  public void provideEnableSelfRegistration_whenConfigTrueAndCliUnset_returnsTrue() {
    Cve202697229DetectorBootstrapModule module = new Cve202697229DetectorBootstrapModule();
    Cve202697229DetectorConfigs configs = new Cve202697229DetectorConfigs();
    configs.enableSelfRegistration = true;
    assertThat(module.provideEnableSelfRegistration(new Cve202697229DetectorCliOptions(), configs))
        .isTrue();
  }

  @Test
  public void provideEnableSelfRegistration_whenCliFalseOverridesConfigTrue_returnsFalse() {
    Cve202697229DetectorBootstrapModule module = new Cve202697229DetectorBootstrapModule();
    Cve202697229DetectorCliOptions cliOptions = new Cve202697229DetectorCliOptions();
    cliOptions.enableSelfRegistration = false;
    Cve202697229DetectorConfigs configs = new Cve202697229DetectorConfigs();
    configs.enableSelfRegistration = true;
    assertThat(module.provideEnableSelfRegistration(cliOptions, configs)).isFalse();
  }

  @Test
  public void provideEnableSelfRegistration_whenCliTrueOverridesConfigFalse_returnsTrue() {
    Cve202697229DetectorBootstrapModule module = new Cve202697229DetectorBootstrapModule();
    Cve202697229DetectorCliOptions cliOptions = new Cve202697229DetectorCliOptions();
    cliOptions.enableSelfRegistration = true;
    Cve202697229DetectorConfigs configs = new Cve202697229DetectorConfigs();
    configs.enableSelfRegistration = false;
    assertThat(module.provideEnableSelfRegistration(cliOptions, configs)).isTrue();
  }

  @Test
  public void configsAndCliOptions_bindYamlSnakeCaseKeyAndJCommanderFlag() {
    String prefix = Cve202697229DetectorConfigs.class.getAnnotation(ConfigProperties.class).value();
    assertThat(prefix).isEqualTo("plugins.google.detector.rce.cve202697229");

    TsunamiConfig tsunamiConfig =
        TsunamiConfig.fromYamlData(
            ImmutableMap.of(
                "plugins",
                ImmutableMap.of(
                    "google",
                    ImmutableMap.of(
                        "detector",
                        ImmutableMap.of(
                            "rce",
                            ImmutableMap.of(
                                "cve202697229",
                                ImmutableMap.of("enable_self_registration", true)))))));
    Cve202697229DetectorConfigs parsedConfigs =
        tsunamiConfig.getConfig(prefix, Cve202697229DetectorConfigs.class);
    assertThat(parsedConfigs.enableSelfRegistration).isTrue();

    Cve202697229DetectorCliOptions cliTrue = new Cve202697229DetectorCliOptions();
    JCommander jCommanderTrue = new JCommander();
    jCommanderTrue.addObject(cliTrue);
    jCommanderTrue.parse("--cve-2026-97229-enable-self-registration=true");
    cliTrue.validate();
    assertThat(cliTrue.enableSelfRegistration).isTrue();

    Cve202697229DetectorCliOptions cliFalse = new Cve202697229DetectorCliOptions();
    JCommander jCommanderFalse = new JCommander();
    jCommanderFalse.addObject(cliFalse);
    jCommanderFalse.parse("--cve-2026-97229-enable-self-registration=false");
    cliFalse.validate();
    assertThat(cliFalse.enableSelfRegistration).isFalse();
  }

  private static NetworkService newService(String serviceName, int port) {
    return NetworkService.newBuilder()
        .setTransportProtocol(TransportProtocol.TCP)
        .setServiceName(serviceName)
        .setNetworkEndpoint(forIpAndPort("127.0.0.1", port))
        .build();
  }
}
