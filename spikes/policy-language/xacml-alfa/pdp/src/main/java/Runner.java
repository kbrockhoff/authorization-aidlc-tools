import java.io.File;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import jakarta.xml.bind.Unmarshaller;
import oasis.names.tc.xacml._3_0.core.schema.wd_17.Request;
import oasis.names.tc.xacml._3_0.core.schema.wd_17.Response;
import oasis.names.tc.xacml._3_0.core.schema.wd_17.Result;
import org.ow2.authzforce.core.pdp.api.io.PdpEngineInoutAdapter;
import org.ow2.authzforce.core.pdp.impl.PdpEngineConfiguration;
import org.ow2.authzforce.core.pdp.impl.io.PdpEngineAdapters;
import org.ow2.authzforce.xacml.Xacml3JaxbHelper;

/**
 * Evaluates XACML 3.0 XML requests with AuthzForce Core.
 * usage: Runner <policyDir> <rootPolicySetId> <requestsDir> <out.tsv>
 * Writes one line per request: file \t decision \t statusCode
 */
public class Runner {
    public static void main(String[] args) throws Exception {
        Path policyDir = Path.of(args[0]).toAbsolutePath();
        String rootId = args[1];
        Path reqDir = Path.of(args[2]);
        Path out = Path.of(args[3]);

        StringBuilder locs = new StringBuilder();
        try (Stream<Path> s = Files.list(policyDir)) {
            for (Path p : s.filter(p -> p.toString().endsWith(".xml")).sorted().toList()) {
                locs.append("    <policyLocation>").append(p.toUri()).append("</policyLocation>\n");
            }
        }
        String pdpXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <pdp xmlns="http://authzforce.github.io/core/xmlns/pdp/8"
                 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" version="8.1">
              <policyProvider id="refPolicyProvider" xsi:type="StaticPolicyProvider">
            %s  </policyProvider>
              <rootPolicyRef policySet="true">%s</rootPolicyRef>
            </pdp>
            """.formatted(locs, rootId);
        File conf = File.createTempFile("pdp", ".xml");
        conf.deleteOnExit();
        Files.writeString(conf.toPath(), pdpXml);

        PdpEngineConfiguration cfg = PdpEngineConfiguration.getInstance(conf.toURI().toString());
        Unmarshaller um = Xacml3JaxbHelper.createXacml3Unmarshaller();
        List<Path> reqs;
        try (Stream<Path> s = Files.list(reqDir)) {
            reqs = new ArrayList<>(s.filter(p -> p.toString().endsWith(".xml")).sorted().toList());
        }
        long t0 = System.nanoTime();
        try (PdpEngineInoutAdapter<Request, Response> pdp = PdpEngineAdapters.newXacmlJaxbInoutAdapter(cfg);
             PrintWriter w = new PrintWriter(Files.newBufferedWriter(out))) {
            for (Path p : reqs) {
                Request r = (Request) um.unmarshal(p.toFile());
                Response resp = pdp.evaluate(r);
                Result res = resp.getResults().get(0);
                String status = res.getStatus() == null ? "" : res.getStatus().getStatusCode().getValue();
                w.println(p.getFileName() + "\t" + res.getDecision().value() + "\t" + status);
            }
        }
        System.err.printf("evaluated %d requests in %.1f ms%n", reqs.size(), (System.nanoTime() - t0) / 1e6);
    }
}
