package spike;

import dev.cel.bundle.Cel;
import dev.cel.bundle.CelFactory;
import dev.cel.common.CelAbstractSyntaxTree;
import dev.cel.common.types.ListType;
import dev.cel.common.types.MapType;
import dev.cel.common.types.SimpleType;
import dev.cel.parser.CelStandardMacro;
import dev.cel.verifier.CelVerificationResult;
import dev.cel.verifier.CelVerifier;
import dev.cel.verifier.CelVerifierFactory;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Runs Google's CEL Verifier (dev.cel:verifier) over the scenario's Cerbos CEL
 * conditions. Cerbos V.* variables and C.* constants are inlined by hand (the
 * verifier knows nothing about Cerbos policy files, roles or combining).
 *
 * ENV "cerbos": P and R declared map(string, dyn) - the closest to Cerbos,
 * where P.attr / R.attr are map<string, google.protobuf.Value>.
 * ENV "typed": the same conditions over flattened, typed variables.
 */
public class CerbosCelChecks {
  static final String RANK = "{'public': 0, 'internal': 1, 'confidential': 2}";

  record Check(String id, String what, String mode, String expected, String a, String b) {}

  // ---- Cerbos-environment expressions (V./C. inlined) ----
  static String dom(String P) { return "R.attr.domain in " + P + ".attr.domains"; }
  static final String P1 = "(R.attr.domain in P.attr.domains && " + RANK + "[R.attr.classification] <= " + RANK + "[P.attr.clearance])";
  static final String P6 = "(P.attr.employment == 'contractor' && R.attr.classification == 'confidential')";
  static final String PII_OK = "(!R.attr.pii || P.attr.pii_access)";
  static final String COL_READ = "((" + P1 + " && " + PII_OK + ") || (R.attr.classification == 'public' && " + PII_OK + "))";
  static final String A1_DATA = "('sales' in P.attr.domains && " + RANK + "['confidential'] <= " + RANK + "[P.attr.clearance] && !(P.attr.employment == 'contractor' && 'confidential' == 'confidential'))";
  static final String A1 = "(R.id == 'crm.lookup_customer' && R.attr.agent == 'sales_assistant' && " + A1_DATA + ")";
  static final String A1_X6 = "(R.id == 'crm.lookup_customer' && R.attr.agent == 'sales_assistant' && 'sales' in P.attr.domains)";
  static final String A2S = "(R.id == 'crm.issue_refund' && R.attr.agent == 'sales_assistant' && has(R.attr.input.amount) && R.attr.input.amount <= 500.0)";
  static final String A2S_X4 = "(R.id == 'crm.issue_refund' && R.attr.agent == 'sales_assistant')";
  static final String P1_X2 = "(R.attr.domain in P.attr.domains && true)";

  // ---- hand-expanded Cerbos combining for one data action, two role classes:
  // roles = {sales_contractor (sc), any other role (o)}; P1 allow on roles ["*"];
  // P6 deny either on ["*"] (correct) or on [sales_contractor] (X1c).
  static String decision(boolean p6Star) {
    String allowSc = "(" + P1 + " && !" + P6 + ")";
    String allowO = p6Star ? "(" + P1 + " && !" + P6 + ")" : P1;
    return "((has_sc && " + allowSc + ") || (has_o && " + allowO + "))";
  }

  // JSON-Schema facts Cerbos enforces (schema.enforcement=reject), as CEL guards.
  static String fld(String root, String f, String type) {
    return "has(" + root + ".attr." + f + ") && type(" + root + ".attr." + f + ") == " + type;
  }
  static final String ASSUME_CERBOS = "(has(P.attr) && type(P.attr) == map && has(R.attr) && type(R.attr) == map && type(R.id) == string"
      + " && " + fld("P", "clearance", "string") + " && P.attr.clearance in ['public','internal','confidential']"
      + " && " + fld("P", "employment", "string") + " && P.attr.employment in ['employee','contractor']"
      + " && " + fld("P", "domains", "list") + " && " + fld("P", "pii_access", "bool")
      + " && " + fld("R", "domain", "string") + " && " + fld("R", "classification", "string")
      + " && R.attr.classification in ['public','internal','confidential'] && " + fld("R", "pii", "bool")
      + " && " + fld("R", "agent", "string")
      + " && (!has(R.attr.input) || type(R.attr.input) == map) && (!has(R.attr.input) || !has(R.attr.input.amount) || type(R.attr.input.amount) == double))";
  static final String ASSUME_TYPED = "(p_clearance in ['public','internal','confidential'] && p_employment in ['employee','contractor']"
      + " && r_classification in ['public','internal','confidential'])";
  static String assume = ASSUME_CERBOS;

  static List<Check> checks() {
    List<Check> c = new ArrayList<>();
    c.add(new Check("C1", "P1 condition satisfiable (witness)", "sat", "VERIFIED", P1, null));
    c.add(new Check("C2", "P6 condition satisfiable (witness)", "sat", "VERIFIED", P6, null));
    c.add(new Check("C3", "I2 agent path: A1 => user is not a contractor", "valid", "VERIFIED", "!" + A1 + " || P.attr.employment != 'contractor'", null));
    c.add(new Check("C3-X6", "same, with X6 mutant of A1", "valid", "VIOLATED", "!" + A1_X6 + " || P.attr.employment != 'contractor'", null));
    c.add(new Check("C4", "A2 sales: allowed => amount <= 500", "valid", "VERIFIED", "!" + A2S + " || R.attr.input.amount <= 500.0", null));
    c.add(new Check("C4-X4", "same, with X4 mutant (bound dropped)", "valid", "VIOLATED", "!" + A2S_X4 + " || (has(R.attr.input.amount) && R.attr.input.amount <= 500.0)", null));
    c.add(new Check("C5", "I3 (expression level): A1 data part == table P1 && !P6 at sales.customers", "valid", "VERIFIED",
        "!(R.attr.domain == 'sales' && R.attr.classification == 'confidential') || (" + A1_DATA + " == (" + P1 + " && !" + P6 + "))", null));
    c.add(new Check("C6", "P1 read => classification <= clearance", "valid", "VERIFIED", "!" + P1 + " || " + RANK + "[R.attr.classification] <= " + RANK + "[P.attr.clearance]", null));
    c.add(new Check("C6-X2", "same, with X2 mutant", "valid", "VIOLATED", "!" + P1_X2 + " || " + RANK + "[R.attr.classification] <= " + RANK + "[P.attr.clearance]", null));
    c.add(new Check("C7", "I1 (column rule only): column read => !pii || pii_access", "valid", "VERIFIED", "!" + COL_READ + " || !R.attr.pii || P.attr.pii_access", null));
    c.add(new Check("C8", "A1 refactor equivalence: inlined vs hand-simplified", "equiv", "VERIFIED", A1,
        "(R.id == 'crm.lookup_customer' && R.attr.agent == 'sales_assistant' && 'sales' in P.attr.domains && P.attr.clearance == 'confidential' && P.attr.employment != 'contractor')"));
    c.add(new Check("C9", "I2 over HAND-EXPANDED combining, P6 roles [*]", "valid", "VERIFIED",
        "!(" + decision(true) + " && P.attr.employment == 'contractor' && R.attr.classification == 'confidential')", null));
    c.add(new Check("C9-X1c", "same, P6 roles [sales_contractor] (cross-role pitfall)", "valid", "VIOLATED",
        "!(" + decision(false) + " && P.attr.employment == 'contractor' && R.attr.classification == 'confidential')", null));
    return c;
  }

  static String typed(String e) {
    // Flatten to typed variables for ENV "typed".
    return e.replace("P.attr.domains", "p_domains").replace("P.attr.clearance", "p_clearance")
        .replace("P.attr.employment", "p_employment").replace("P.attr.pii_access", "p_pii_access")
        .replace("R.attr.domain", "r_domain").replace("R.attr.classification", "r_classification")
        .replace("R.attr.pii", "r_pii").replace("R.attr.agent", "r_agent").replace("R.id", "r_id")
        .replace("has(R.attr.input.amount)", "r_has_amount").replace("R.attr.input.amount", "r_amount");
  }

  public static void main(String[] args) throws Exception {
    MapType md = MapType.create(SimpleType.STRING, SimpleType.DYN);
    Cel cerbosEnv = CelFactory.plannerCelBuilder().setStandardMacros(CelStandardMacro.STANDARD_MACROS)
        .addVar("P", md).addVar("R", md).addVar("has_sc", SimpleType.BOOL).addVar("has_o", SimpleType.BOOL).build();
    Cel typedEnv = CelFactory.plannerCelBuilder().setStandardMacros(CelStandardMacro.STANDARD_MACROS)
        .addVar("p_domains", ListType.create(SimpleType.STRING)).addVar("p_clearance", SimpleType.STRING)
        .addVar("p_employment", SimpleType.STRING).addVar("p_pii_access", SimpleType.BOOL)
        .addVar("r_domain", SimpleType.STRING).addVar("r_classification", SimpleType.STRING)
        .addVar("r_pii", SimpleType.BOOL).addVar("r_agent", SimpleType.STRING).addVar("r_id", SimpleType.STRING)
        .addVar("r_has_amount", SimpleType.BOOL).addVar("r_amount", SimpleType.DOUBLE)
        .addVar("has_sc", SimpleType.BOOL).addVar("has_o", SimpleType.BOOL).build();
    if (System.getProperty("evalSpurious") != null) {
      // Evaluate the dyn-env counterexample P={"attr":{}}, R={"attr":{}} with the CEL runtime.
      java.util.Map<String, Object> empty = java.util.Map.of("attr", java.util.Map.of());
      for (Check k : checks()) {
        if (!k.mode().equals("valid")) continue;
        String e = "!" + ASSUME_CERBOS + " || (" + k.a() + ")";
        Object out;
        try {
          out = cerbosEnv.createProgram(cerbosEnv.compile(e).getAst()).eval(
              java.util.Map.of("P", empty, "R", empty, "has_sc", true, "has_o", true));
        } catch (Exception ex) { out = "error: " + ex.getMessage(); }
        System.out.println("eval " + k.id() + " on P={attr:{}},R={attr:{}} -> " + out);
      }
      return;
    }
    int timeout = Integer.parseInt(System.getProperty("timeoutSec", "30"));
    for (String env : new String[] {"cerbos", "typed"}) {
      Cel cel = env.equals("cerbos") ? cerbosEnv : typedEnv;
      CelVerifier v = CelVerifierFactory.newVerifier(cel).setTimeout(Duration.ofSeconds(timeout)).build();
      for (Check k : checks()) {
        String asm = env.equals("typed") ? ASSUME_TYPED : ASSUME_CERBOS;
        String a0 = env.equals("typed") ? typed(k.a()) : k.a();
        String b = k.b() == null ? null : (env.equals("typed") ? typed(k.b()) : k.b());
        boolean useAssume = !System.getProperty("noAssume", "false").equals("true");
        String a = !useAssume ? a0 : switch (k.mode()) {
          case "sat" -> asm + " && (" + a0 + ")";
          case "valid" -> "!" + asm + " || (" + a0 + ")";
          default -> "!" + asm + " || ((" + a0 + ") == (" + b + "))";
        };
        String mode = useAssume && k.mode().equals("equiv") ? "valid" : k.mode();
        long t0 = System.nanoTime();
        String status, msg;
        try {
          CelAbstractSyntaxTree astA = cel.compile(a).getAst();
          CelVerificationResult r = switch (mode) {
            case "sat" -> v.isSatisfiable(astA);
            case "valid" -> v.isAlwaysTrue(astA);
            default -> v.verifyEquivalence(astA, cel.compile(b).getAst());
          };
          status = r.status().toString();
          msg = r.message();
        } catch (Exception e) {
          status = "ERROR";
          msg = e.getClass().getSimpleName() + ": " + e.getMessage();
        }
        long ms = (System.nanoTime() - t0) / 1_000_000;
        System.out.printf("%s|%s|%s|%s|%s|%d|%s|%s%n", env + (useAssume ? "+schema" : ""), k.id(), k.mode(), k.expected(), status, ms,
            k.what(), msg == null ? "" : msg.replace("\n", " \\n "));
      }
    }
  }
}
