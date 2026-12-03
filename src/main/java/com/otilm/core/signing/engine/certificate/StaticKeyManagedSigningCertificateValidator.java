package com.otilm.core.signing.engine.certificate;

import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.core.model.signing.CertificatePurposeRequirements;
import com.otilm.core.model.signing.resolved.ResolvedManagedScheme;
import com.otilm.core.model.signing.resolved.ResolvedStaticKeyManagedSigning;
import com.otilm.core.signing.engine.CertificateChain;
import com.otilm.core.signing.engine.error.SigningEngineFailure;
import com.otilm.core.util.CertificateEligibilityUtil;
import com.otilm.core.util.clocksource.ClockSource;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Objects;
import org.springframework.stereotype.Component;

@Component
public class StaticKeyManagedSigningCertificateValidator implements SigningCertificateValidator {

    private static final String VALIDATION_FAILED_CLIENT_MESSAGE = "Signing certificate failed validation.";

    private final ClockSource clockSource;

    public StaticKeyManagedSigningCertificateValidator(ClockSource clockSource) {
        this.clockSource = Objects.requireNonNull(clockSource, "clockSource");
    }

    @Override
    public boolean supports(ResolvedManagedScheme signingScheme) {
        return signingScheme instanceof ResolvedStaticKeyManagedSigning;
    }

    @Override
    public ValidationResult validate(ResolvedManagedScheme signingScheme, SigningWorkflowType workflowType,
            boolean qualifiedTimestamp, CertificatePurposeRequirements certificatePurpose) {
        if (!(signingScheme instanceof ResolvedStaticKeyManagedSigning signingSchemeModel)) {
            return ValidationResult
                    .nok(SigningEngineFailure.MISCONFIGURED,
                            "The signing scheme '%s' is not supported by 'StaticKeyManagedSigningCertificateValidator'."
                                    .formatted(signingScheme.getClass().getSimpleName()),
                            "The system is misconfigured.");
        }
        if (!CertificateEligibilityUtil
                .isCertificateDigitalSigningAcceptable(signingSchemeModel.certificate(), signingSchemeModel.keyItems(),
                        workflowType, qualifiedTimestamp, certificatePurpose)) {
            return ValidationResult
                    .nok(SigningEngineFailure.MISCONFIGURED,
                            "Signing certificate is not acceptable for %s%s"
                                    .formatted(qualifier(workflowType, qualifiedTimestamp), workflowType.getCode()),
                            VALIDATION_FAILED_CLIENT_MESSAGE);
        }
        return validateValidityWindow(signingSchemeModel.chain());
    }

    /**
     * The stored validation status changes only when the certificate is next validated, which may be days away or never
     * when the RA profile turns validation off, so the leaf's own validity window is checked at signing time. Both
     * bounds are inclusive (RFC 5280 §4.1.2.5).
     */
    private ValidationResult validateValidityWindow(CertificateChain chain) {
        if (chain == null) {
            return ValidationResult
                    .nok(SigningEngineFailure.MISCONFIGURED, "Signing certificate chain is missing.",
                            VALIDATION_FAILED_CLIENT_MESSAGE);
        }
        X509Certificate certificate = chain.signingCertificate();
        Instant now = clockSource.wallTimeInstant();
        Instant notBefore = certificate.getNotBefore().toInstant();
        Instant notAfter = certificate.getNotAfter().toInstant();
        if (now.isBefore(notBefore)) {
            return ValidationResult
                    .nok(SigningEngineFailure.MISCONFIGURED,
                            "Signing certificate is not yet valid (validity window: %s to %s, current time: %s)"
                                    .formatted(notBefore, notAfter, now),
                            VALIDATION_FAILED_CLIENT_MESSAGE);
        }
        if (now.isAfter(notAfter)) {
            return ValidationResult
                    .nok(SigningEngineFailure.MISCONFIGURED,
                            "Signing certificate has expired (validity window: %s to %s, current time: %s)"
                                    .formatted(notBefore, notAfter, now),
                            VALIDATION_FAILED_CLIENT_MESSAGE);
        }
        return ValidationResult.ok();
    }

    /** The qualified/non-qualified distinction is an ETSI EN 319 421 concept, so it only qualifies timestamping. */
    private static String qualifier(SigningWorkflowType workflowType, boolean qualifiedTimestamp) {
        if (workflowType != SigningWorkflowType.TIMESTAMPING) {
            return "";
        }
        return qualifiedTimestamp ? "qualified " : "non-qualified ";
    }
}
