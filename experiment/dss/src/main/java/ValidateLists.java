import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.jaxb.object.Message;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;

import java.io.File;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Validates signed files with the DSS library and its default validation policy.
 * Usage: ValidateLists <directory of trusted PEM certificates> <file>...
 * The certificates in the directory are the only trust anchors. No revocation or AIA source is used.
 * Prints one tab-separated line per signature, counter signatures included.
 */
public class ValidateLists {
    public static void main(String[] args) {
        CommonTrustedCertificateSource trusted = new CommonTrustedCertificateSource();
        File[] pems = new File(args[0]).listFiles((d, n) -> n.endsWith(".pem"));
        java.util.Arrays.sort(pems);
        for (File pem : pems) {
            try {
                trusted.addCertificate(DSSUtils.loadCertificate(pem));
                System.out.println("trusted\t" + pem.getName() + "\tloaded");
            } catch (Exception e) {
                System.out.println("trusted\t" + pem.getName() + "\tERROR " + e.getClass().getSimpleName() + ": " + e.getMessage());
                // Diagnostic: load the same file directly with the BouncyCastle provider and with the JDK provider.
                for (String provider : new String[] {"BC", "JDK"}) {
                    try (java.io.FileInputStream in = new java.io.FileInputStream(pem)) {
                        java.security.cert.CertificateFactory cf = provider.equals("BC")
                                ? java.security.cert.CertificateFactory.getInstance("X.509", new org.bouncycastle.jce.provider.BouncyCastleProvider())
                                : java.security.cert.CertificateFactory.getInstance("X.509");
                        java.security.cert.X509Certificate c = (java.security.cert.X509Certificate) cf.generateCertificate(in);
                        System.out.println("trusted\t" + pem.getName() + "\t" + provider + " parses it, signature algorithm " + c.getSigAlgName());
                    } catch (Exception d) {
                        System.out.println("trusted\t" + pem.getName() + "\t" + provider + " fails: " + d.getClass().getSimpleName() + ": " + d.getMessage());
                    }
                }
            }
        }
        CommonCertificateVerifier verifier = new CommonCertificateVerifier();
        verifier.setTrustedCertSources(trusted);
        verifier.setAIASource(null);
        verifier.setCrlSource(null);
        verifier.setOcspSource(null);
        for (int i = 1; i < args.length; i++) {
            String file = args[i];
            try {
                SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(new FileDocument(file));
                validator.setCertificateVerifier(verifier);
                Reports reports = validator.validateDocument();
                SimpleReport simple = reports.getSimpleReport();
                DiagnosticData diagnostic = reports.getDiagnosticData();
                List<String> ids = simple.getSignatureIdList();
                if (ids.isEmpty()) {
                    System.out.println(file + "\t-\tno signature found");
                }
                for (String id : ids) {
                    SignatureWrapper sig = diagnostic.getSignatureById(id);
                    String errors = simple.getAdESValidationErrors(id).stream().map(Message::getValue)
                            .collect(Collectors.joining(" | "));
                    System.out.println(String.join("\t", file, sig.isCounterSignature() ? "counter" : "main",
                            String.valueOf(sig.getSignatureAlgorithm()), "intact=" + sig.isSignatureIntact(),
                            "valid=" + sig.isSignatureValid(), String.valueOf(simple.getIndication(id)),
                            String.valueOf(simple.getSubIndication(id)), errors));
                }
            } catch (Exception e) {
                System.out.println(file + "\t-\tERROR " + e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        }
    }
}
