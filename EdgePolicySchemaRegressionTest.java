/** Direct method checks for bodies the trace parser cannot represent as null. */
public final class EdgePolicySchemaRegressionTest {
    private static int checks;

    private static void check(boolean actual, boolean expected, String name) {
        if (actual != expected) {
            throw new AssertionError(name + ": expected " + expected + ", got " + actual);
        }
        checks++;
        System.out.println("PASS: " + name);
    }

    public static void main(String[] args) {
        EdgePolicy policy = new EdgePolicy();

        // These calls must return a decision without dereferencing a null body.
        check(policy.validateSchema("GET", "/users/alice", null), true,
            "GET null body is valid");
        check(policy.validateSchema("POST", "/orders/alice", null), false,
            "POST null body is invalid");

        // Distinguish an empty GET body from a nonempty one.
        check(policy.validateSchema("GET", "/users/alice", ""), true,
            "GET empty body is valid");
        check(policy.validateSchema("GET", "/users/alice", "-"), true,
            "GET missing-body marker is valid");
        check(policy.validateSchema("GET", "/users/alice", "extra=1"), false,
            "GET nonempty body is invalid");

        check(policy.validateSchema("POST", "/orders/alice", ""), false,
            "POST empty body is invalid");
        check(policy.validateSchema("POST", "/orders/alice", "item=book;amount=2"), true,
            "POST valid body is accepted");

        System.out.println("PASS: " + checks + " schema regression checks");
    }
}
