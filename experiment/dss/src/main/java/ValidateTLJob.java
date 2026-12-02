import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.job.ValidationInfoRecord;
import eu.europa.esig.dss.model.tsl.LOTLInfo;
import eu.europa.esig.dss.model.tsl.TLInfo;
import eu.europa.esig.dss.model.tsl.TLValidationJobSummary;
import eu.europa.esig.dss.model.tsl.TrustProperties;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.tsl.TrustedListsCertificateSource;
import eu.europa.esig.dss.spi.x509.CommonCertificateSource;
import eu.europa.esig.dss.tsl.job.TLValidationJob;
import eu.europa.esig.dss.tsl.source.LOTLSource;
import eu.europa.esig.dss.tsl.source.TLSource;
import eu.europa.esig.dss.tsl.sync.ExpirationAndSignatureCheckStrategy;

import java.io.File;
import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Loads the re-signed lists through the trusted-list job of DSS, the component that relying parties use to build
 * their trust store from trusted lists, instead of the generic signature validator of ValidateLists.
 * Usage: ValidateTLJob <signer certificate PEM> <default|strict> <variant directory>...
 * Every national list of a variant directory is a TLSource and the LOTL a LOTLSource whose pointers are not followed,
 * each with the test certificate as its only signing certificate. The files are read offline from the directory.
 * "default" keeps the synchronization strategy of TLValidationJob, "strict" uses ExpirationAndSignatureCheckStrategy,
 * which synchronizes only lists that are not expired and whose signature is valid.
 * Prints one tab-separated line per list: strategy, variant/file, signature valid, result of the signature validation
 * (indication or the error that stopped it), and the number of service certificates that reached the trust store.
 */
public class ValidateTLJob {
    public static void main(String[] args) {
        CertificateToken signer = DSSUtils.loadCertificate(new File(args[0]));
        String strategy = args[1];
        for (int i = 2; i < args.length; i++) {
            run(new File(args[i]), signer, strategy);
        }
    }

    private static CommonCertificateSource signerSource(CertificateToken signer) {
        CommonCertificateSource source = new CommonCertificateSource();
        source.addCertificate(signer);
        return source;
    }

    private static void run(File dir, CertificateToken signer, String strategy) {
        File[] files = dir.listFiles((d, n) -> n.endsWith(".xml"));
        Arrays.sort(files);
        List<TLSource> tls = new ArrayList<>();
        List<LOTLSource> lotls = new ArrayList<>();
        for (File f : files) {
            String url = f.toURI().toString();
            if (f.getName().equals("eu-lotl.xml")) {
                LOTLSource lotl = new LOTLSource();
                lotl.setUrl(url);
                lotl.setCertificateSource(signerSource(signer));
                lotl.setTlPredicate(pointer -> false);
                lotls.add(lotl);
            } else {
                TLSource tl = new TLSource();
                tl.setUrl(url);
                tl.setCertificateSource(signerSource(signer));
                tls.add(tl);
            }
        }
        TLValidationJob job = new TLValidationJob();
        job.setOfflineDataLoader(url -> new FileDocument(new File(URI.create(url))));
        job.setTrustedListSources(tls.toArray(new TLSource[0]));
        job.setListOfTrustedListSources(lotls.toArray(new LOTLSource[0]));
        TrustedListsCertificateSource store = new TrustedListsCertificateSource();
        job.setTrustedListCertificateSource(store);
        if (strategy.equals("strict")) {
            job.setSynchronizationStrategy(new ExpirationAndSignatureCheckStrategy());
        }
        job.offlineRefresh();

        Map<String, Integer> anchors = new HashMap<>();
        for (CertificateToken token : store.getCertificates()) {
            for (TrustProperties tp : store.getTrustServices(token)) {
                anchors.merge(tp.getTLInfo().getUrl(), 1, Integer::sum);
            }
        }
        TLValidationJobSummary summary = job.getSummary();
        for (LOTLInfo info : summary.getLOTLInfos()) {
            print(strategy, dir, info, anchors);
        }
        for (TLInfo info : summary.getOtherTLInfos()) {
            print(strategy, dir, info, anchors);
        }
    }

    private static void print(String strategy, File dir, TLInfo info, Map<String, Integer> anchors) {
        ValidationInfoRecord v = info.getValidationCacheInfo();
        String result;
        if (v == null) {
            result = "no validation record";
        } else if (v.isError()) {
            String message = v.getExceptionMessage() == null ? "" : v.getExceptionMessage().replaceAll("\\s+", " ");
            result = "ERROR " + message.substring(0, Math.min(message.length(), 160));
        } else {
            result = v.getIndication() + " " + v.getSubIndication();
        }
        String file = new File(URI.create(info.getUrl())).getName();
        System.out.println(strategy + "\t" + dir.getName() + "/" + file + "\t" + (v != null && v.isValid())
                + "\t" + result + "\t" + anchors.getOrDefault(info.getUrl(), 0));
    }
}
