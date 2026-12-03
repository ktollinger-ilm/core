package com.otilm.core.signing.engine.certificate;

import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.core.model.crypto.CryptographicKeyItemModelFixtures;
import com.otilm.core.model.crypto.CryptographicKeyItemOperationModel;
import com.otilm.core.model.signing.CertificatePurposeRequirements;
import com.otilm.core.model.signing.SigningCertificateBuilder;
import com.otilm.core.model.signing.resolved.ResolvedStaticKeyManagedSigning;
import com.otilm.core.signing.engine.CertificateChain;
import com.otilm.core.signing.engine.error.SigningEngineFailure;
import com.otilm.core.util.CertificateTestUtil;
import com.otilm.core.util.clocksource.TestClockSource;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class StaticKeyManagedSigningCertificateValidatorTest {

    private static final Instant NOT_BEFORE = Instant.parse("2026-01-01T00:00:00Z");

    private static final Instant NOT_AFTER = Instant.parse("2027-01-01T00:00:00Z");

    private static final Instant FIXED_NOW = Instant.parse("2026-06-01T12:00:00Z");

    private static final List<CryptographicKeyItemOperationModel> SIGNING_KEY_ITEMS = List
            .of(CryptographicKeyItemModelFixtures.activeSigningPrivateKey(KeyAlgorithm.RSA),
                    CryptographicKeyItemModelFixtures.publicKey(KeyAlgorithm.RSA));

    private static CertificateChain activeChain;

    private TestClockSource clock;

    private StaticKeyManagedSigningCertificateValidator provider;

    @BeforeAll
    static void createCertificateFixture() throws Exception {
        activeChain = CertificateChain.of(CertificateTestUtil.createCertificateValidBetween(NOT_BEFORE, NOT_AFTER));
    }

    @BeforeEach
    void createValidator() {
        clock = TestClockSource.ofWallTime(FIXED_NOW);
        provider = new StaticKeyManagedSigningCertificateValidator(clock);
    }

    // ── supports() ───────────────────────────────────────────────────────────

    @Test
    void returnsTrue_whenSchemeIsStaticKeyManagedSigning() {
        // given
        var scheme = new ResolvedStaticKeyManagedSigning(SigningCertificateBuilder.valid(), SIGNING_KEY_ITEMS,
                activeChain, List.of());

        // when
        boolean supported = provider.supports(scheme);

        // then
        assertThat(supported).isTrue();
    }

    // ── validate() ───────────────────────────────────────────────────────────

    @Test
    void returnsNok_whenCertificateIsNotAcceptableForNonQualifiedTimestamping() {
        // given — a revoked certificate is not acceptable for signing
        var certificate = SigningCertificateBuilder.aSigningCertificate().state(CertificateState.REVOKED).build();
        var scheme = new ResolvedStaticKeyManagedSigning(certificate, SIGNING_KEY_ITEMS, activeChain, List.of());

        // when
        ValidationResult result = provider
                .validate(scheme, SigningWorkflowType.TIMESTAMPING, false, CertificatePurposeRequirements.NONE);

        // then
        assertThat(result).isInstanceOf(ValidationResult.Nok.class);
        assertThat(((ValidationResult.Nok) result).failure()).isEqualTo(SigningEngineFailure.MISCONFIGURED);
    }

    @Test
    void returnsOk_whenCertificateIsAcceptableForNonQualifiedTimestamping() {
        // given
        var scheme = new ResolvedStaticKeyManagedSigning(SigningCertificateBuilder.valid(), SIGNING_KEY_ITEMS,
                activeChain, List.of());

        // when
        ValidationResult result = provider
                .validate(scheme, SigningWorkflowType.TIMESTAMPING, false, CertificatePurposeRequirements.NONE);

        // then
        assertThat(result).isInstanceOf(ValidationResult.Ok.class);
    }

    @Test
    void returnsNok_whenCertificateHasNoQcComplianceForQualifiedTimestamping() {
        // given — qcCompliance is absent, which is required for qualified timestamps (ETSI EN 319 421)
        var scheme = new ResolvedStaticKeyManagedSigning(SigningCertificateBuilder.valid(), SIGNING_KEY_ITEMS,
                activeChain, List.of());

        // when
        ValidationResult result = provider
                .validate(scheme, SigningWorkflowType.TIMESTAMPING, true, CertificatePurposeRequirements.NONE);

        // then
        assertThat(result).isInstanceOf(ValidationResult.Nok.class);
        assertThat(((ValidationResult.Nok) result).failure()).isEqualTo(SigningEngineFailure.MISCONFIGURED);
    }

    @Test
    void returnsOk_whenCertificateIsAcceptableForQualifiedTimestamping() {
        // given
        var certificate = SigningCertificateBuilder.aSigningCertificate().qcCompliance(true).build();
        var scheme = new ResolvedStaticKeyManagedSigning(certificate, SIGNING_KEY_ITEMS, activeChain, List.of());

        // when
        ValidationResult result = provider
                .validate(scheme, SigningWorkflowType.TIMESTAMPING, true, CertificatePurposeRequirements.NONE);

        // then
        assertThat(result).isInstanceOf(ValidationResult.Ok.class);
    }

    @Test
    void appliesTheRfc3161RuleOnlyForTimestamping() {
        // given — a certificate whose EKU is not exclusive-critical timeStamping
        var scheme = aSchemeWithPlainDigitalSignatureCertificate();

        // when
        ValidationResult timestamping = provider
                .validate(scheme, SigningWorkflowType.TIMESTAMPING, false, CertificatePurposeRequirements.NONE);
        ValidationResult contentSigning = provider
                .validate(scheme, SigningWorkflowType.CONTENT_SIGNING, false, CertificatePurposeRequirements.NONE);

        // then
        assertThat(timestamping).isInstanceOf(ValidationResult.Nok.class);
        assertThat(((ValidationResult.Nok) timestamping).failure()).isEqualTo(SigningEngineFailure.MISCONFIGURED);
        assertThat(((ValidationResult.Nok) timestamping).logMessage())
                .isEqualTo("Signing certificate is not acceptable for non-qualified timestamping");
        assertThat(contentSigning).isInstanceOf(ValidationResult.Ok.class);
    }

    @Test
    void returnsNok_whenCertificateHasExpired() {
        // given
        var pastNotAfter = NOT_AFTER.plusSeconds(1);
        clock.wallTimeMillis(pastNotAfter.toEpochMilli());
        var scheme = new ResolvedStaticKeyManagedSigning(SigningCertificateBuilder.valid(), SIGNING_KEY_ITEMS,
                activeChain, List.of());

        // when
        ValidationResult result = provider
                .validate(scheme, SigningWorkflowType.TIMESTAMPING, false, CertificatePurposeRequirements.NONE);

        // then
        assertThat(result).isInstanceOfSatisfying(ValidationResult.Nok.class, nok -> {
            assertThat(nok.failure()).isEqualTo(SigningEngineFailure.MISCONFIGURED);
            assertThat(nok.logMessage())
                    .contains("has expired")
                    .contains(NOT_BEFORE.toString())
                    .contains(NOT_AFTER.toString())
                    .contains(pastNotAfter.toString());
            assertThat(nok.clientMessage()).isEqualTo("Signing certificate failed validation.");
        });
    }

    @Test
    void returnsNok_whenCertificateIsNotYetValid() {
        // given
        var beforeNotBefore = NOT_BEFORE.minusSeconds(1);
        clock.wallTimeMillis(beforeNotBefore.toEpochMilli());
        var scheme = new ResolvedStaticKeyManagedSigning(SigningCertificateBuilder.valid(), SIGNING_KEY_ITEMS,
                activeChain, List.of());

        // when
        ValidationResult result = provider
                .validate(scheme, SigningWorkflowType.TIMESTAMPING, false, CertificatePurposeRequirements.NONE);

        // then
        assertThat(result).isInstanceOfSatisfying(ValidationResult.Nok.class, nok -> {
            assertThat(nok.failure()).isEqualTo(SigningEngineFailure.MISCONFIGURED);
            assertThat(nok.logMessage())
                    .contains("is not yet valid")
                    .contains(NOT_BEFORE.toString())
                    .contains(NOT_AFTER.toString())
                    .contains(beforeNotBefore.toString());
            assertThat(nok.clientMessage()).isEqualTo("Signing certificate failed validation.");
        });
    }

    @Test
    void returnsOk_whenCurrentTimeEqualsNotBefore() {
        // given — RFC 5280 §4.1.2.5 includes notBefore in the validity period
        clock.wallTimeMillis(NOT_BEFORE.toEpochMilli());
        var scheme = new ResolvedStaticKeyManagedSigning(SigningCertificateBuilder.valid(), SIGNING_KEY_ITEMS,
                activeChain, List.of());

        // when
        ValidationResult result = provider
                .validate(scheme, SigningWorkflowType.TIMESTAMPING, false, CertificatePurposeRequirements.NONE);

        // then
        assertThat(result).isInstanceOf(ValidationResult.Ok.class);
    }

    @Test
    void returnsOk_whenCurrentTimeEqualsNotAfter() {
        // given — RFC 5280 §4.1.2.5 includes notAfter in the validity period
        clock.wallTimeMillis(NOT_AFTER.toEpochMilli());
        var scheme = new ResolvedStaticKeyManagedSigning(SigningCertificateBuilder.valid(), SIGNING_KEY_ITEMS,
                activeChain, List.of());

        // when
        ValidationResult result = provider
                .validate(scheme, SigningWorkflowType.TIMESTAMPING, false, CertificatePurposeRequirements.NONE);

        // then
        assertThat(result).isInstanceOf(ValidationResult.Ok.class);
    }

    @Test
    void returnsNok_whenCertificateChainIsMissing() {
        // given
        CertificateChain missingChain = null;
        var scheme = new ResolvedStaticKeyManagedSigning(SigningCertificateBuilder.valid(), SIGNING_KEY_ITEMS,
                missingChain, List.of());

        // when
        ValidationResult result = provider
                .validate(scheme, SigningWorkflowType.TIMESTAMPING, false, CertificatePurposeRequirements.NONE);

        // then
        assertThat(result).isInstanceOfSatisfying(ValidationResult.Nok.class, nok -> {
            assertThat(nok.failure()).isEqualTo(SigningEngineFailure.MISCONFIGURED);
            assertThat(nok.logMessage()).isEqualTo("Signing certificate chain is missing.");
            assertThat(nok.clientMessage()).isEqualTo("Signing certificate failed validation.");
        });
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static ResolvedStaticKeyManagedSigning aSchemeWithPlainDigitalSignatureCertificate() {
        var certificate = SigningCertificateBuilder
                .aSigningCertificate()
                .extendedKeyUsageOids(List.of())
                .extendedKeyUsageCritical(false)
                .build();
        return new ResolvedStaticKeyManagedSigning(certificate, SIGNING_KEY_ITEMS, activeChain, List.of());
    }
}
