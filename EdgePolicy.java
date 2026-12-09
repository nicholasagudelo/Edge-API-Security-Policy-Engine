import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.HashSet;

public class EdgePolicy {

    private static final class TokenInfo {
	final String userId;
	final String role;

	TokenInfo(String userId, String role) {
	    this.userId = userId;
	    this.role = role;
	}
    }

    private static final class TokenBucket {
	double tokens;
	long lastMs;

	TokenBucket(double tokens, long lastMs) {
	    this.tokens = tokens;
	    this.lastMs = lastMs;
	}
    }

    private int bucketCapacity = 5;
    private double refillPerSec = 1.0;
    private final Map<String, TokenInfo> tokens = new HashMap<>();
    private final Map<String, TokenBucket> buckets = new HashMap<>();

    public void configureBucket(int capacity, double refillPerSec) {
	this.bucketCapacity = capacity;
	this.refillPerSec = refillPerSec;
    }

    public void registerToken(String token, String userId, String role) {
	tokens.put(token, new TokenInfo(userId, role));
    }

    public boolean allowRateLimit(String ip, long nowMs) {
	//Step 1: Find the bucket belonging to Client IP
	TokenBucket bucket = buckets.get(ip);

	if (bucket == null) {
	    //Step 2: Create and store a full bucket if none exists
	    bucket = new TokenBucket(bucketCapacity, nowMs);
	    buckets.put(ip, bucket);
	}

	//Step 3: Determine time passed since last request
	long time_passed_ms = nowMs - bucket.lastMs;

	//Step 4: Replenish bucket

	//Step 4.a: Convert ms into seconds
	double elapsed_time_s = Math.max(0.0, time_passed_ms/1000.0);

	//Step 4.b: Refill bucket until cap
	bucket.tokens = Math.min(bucketCapacity,
		bucket.tokens + elapsed_time_s * refillPerSec);

	//Step 5: Update stored timestamp
	bucket.lastMs = Math.max(bucket.lastMs, nowMs);

	//Step 5: Check if there's at least one token available
	if (bucket.tokens >= 1) {
	    bucket.tokens = bucket.tokens - 1.0;
	    return true;
	}
	return false;
    }

    public String checkAuthAndBola(String token, String path) {
	//Step 1: Does the token exist in the registered-token map (Stores authentication tokens for their respective users)?

	boolean token_exists = token != null && !"-".equals(token); 	
	TokenInfo info = tokens.get(token);
	boolean token_info_exists = info != null;

	if (!token_exists || !token_info_exists) return "UNAUTHENTICATED";

	//Step 2: Does the path begin with slash?
	if (path == null || !path.startsWith("/")) return "UNKNOWN_ROUTE";

	String[] routes = path.substring(1).split("/", -1);

	boolean valid_start = 
	    routes[0].equals("users") || routes[0].equals("orders");
	boolean two_segments = 
	    routes.length >= 2;
	boolean nonempty_second_segment = two_segments && !routes[1].isEmpty();

	if (!valid_start || !two_segments || !nonempty_second_segment) return "UNKNOWN_ROUTE";

	//Step 3: Do owners and users match?
	String path_owner 		= routes[1];
	String requesting_userID 	= info.userId;
	String requesting_role 		= info.role;

	boolean authorized = 
	    requesting_role.equals("admin") || requesting_userID.equals(path_owner);

	if (!authorized) return "BOLA_FORBIDDEN";
	return "OK";
    }

    public boolean validateSchema(String method, String path, String body) {
	//Step 0: Check parameters
	boolean method_exists 	= method != null;
	boolean body_exists = body != null && !body.isEmpty();
	boolean path_exists	= path != null;

	if (!method_exists) return false;

	//Step 1: Is it GET or POST?
	boolean valid_GET  = 
	    method.equals("GET");

	if (valid_GET) return body == null || body.isEmpty() || body.equals("-");

	
	boolean valid_POST =
	    method.equals("POST") 
	    && path_exists
	    && path.startsWith("/orders/");

	if (!valid_POST) return false;

	if (body == null || !body_exists || body.equals("-")) return false;

	//Step 2: If the POST is permitted...
	Set<String> reviewed_keys = new HashSet<>();

	for (String pair : body.split(";", -1)) {
	    String[] parts = pair.split("=", -1);
	    boolean pair_complete =
		parts.length == 2 && !parts[0].isEmpty() && !parts[1].isEmpty();

	    if (!pair_complete) return false;

	    String key 	= parts[0];
	    String value	= parts[1];

	    //Step 2.a: Is the key permitted?
	    boolean valid_key =
		key.equals("item") || key.equals("amount");

	    if (!valid_key) return false;

	    //Step 2.b: Is the key a duplicate?
	    if (!reviewed_keys.add(key)) return false;

	    //Step 2.c: What are the values rules?
	    if (key.equals("item")) {
		if (!value.matches("[A-Za-z0-9_-]{1,32}")) {
		    return false;
		}
	    } else if (key.equals("amount")) {
		try {
		    int amount = Integer.parseInt(value);

		    if (amount < 1 || amount > 10000) {
			return false;
		    }
		} catch (NumberFormatException e) {
		    return false;
		}
	    }
	}
	boolean both_keys_present = 
	    reviewed_keys.contains("item") && reviewed_keys.contains("amount");
	return both_keys_present;
    }

    public Main.Decision evaluate(Main.Request req) {
	//Step 1: Does the current client (req.ip) have at least one token for this request?
	//Main.decision(allowed, statusCode, reason, userId);
	if (!allowRateLimit(req.ip, req.timestampMs)) return new Main.Decision(false, 429, "RATE_LIMIT", "-");

	//Step 2: Is the cient IP autheticated?
	String reason = checkAuthAndBola(req.token, req.path);

	if (!reason.equals("OK")) {
	    //STep 2.a: Why did it fail to be authenticated?
	    int error_number;
	    switch (reason) {
		case "UNAUTHENTICATED":
		    error_number = 401;
		    break;
		default:
		    error_number = 403;
	    }

	    return new Main.Decision(false, error_number, reason, "-");
	}
	//Step 3: Is the client's schema valid?
	if (!validateSchema(req.method, req.path, req.body)) return new Main.Decision(false, 400, "SCHEMA_INVALID", "-");

	//Step 4: If all checks passed, then...
	TokenInfo info = tokens.get(req.token);
	return new Main.Decision(true, 200, "OK", info.userId);
    }
}
