import java.io.BufferedReader;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.json.JSONObject;
import org.json.JSONException;

import com.catalyst.advanced.CatalystAdvancedIOHandler;

public class Sample implements CatalystAdvancedIOHandler {
    private static final Logger LOGGER =
        Logger.getLogger(Sample.class.getName());

    @Override
    public void runner(
            HttpServletRequest request,
            HttpServletResponse response) throws Exception {

        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");

        String path = request.getRequestURI();

        if ("/health".equals(path) && "GET".equalsIgnoreCase(request.getMethod())) {
            response.setStatus(200);
            response.getWriter().write(
                new JSONObject()
                    .put("status", "ok")
                    .put("service", "zero-trust-iot-event-api")
                    .put("mode", "validation_only")
                    .toString()
            );
            return;
        }

        if (!"/telemetry".equals(path)) {
            writeError(response, 404, "NOT_FOUND",
                "Use GET /health or POST /telemetry");
            return;
        }

        if (!"POST".equalsIgnoreCase(request.getMethod())) {
            response.setHeader("Allow", "POST");
            writeError(response, 405, "METHOD_NOT_ALLOWED",
                "POST is required for /telemetry");
            return;
        }

        String expectedToken = System.getenv("IOT_EVENT_TOKEN");
        String authorization = request.getHeader("Authorization");

        if (expectedToken == null || expectedToken.isBlank()) {
            LOGGER.severe("IOT_EVENT_TOKEN is not configured");
            writeError(response, 503, "AUTH_NOT_CONFIGURED",
                "Event authentication is not configured");
            return;
        }

        if (authorization == null
                || !authorization.startsWith("Bearer ")
                || !java.security.MessageDigest.isEqual(
                    authorization.substring("Bearer ".length())
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8),
                    expectedToken.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
            writeError(response, 401, "UNAUTHORIZED",
                "A valid bearer token is required");
            return;
        }

        try {
            StringBuilder body = new StringBuilder();
            try (BufferedReader reader = request.getReader()) {
                String line;
                while ((line = reader.readLine()) != null) {
                    body.append(line);
                    if (body.length() > 16384) {
                        writeError(response, 413, "PAYLOAD_TOO_LARGE",
                            "Request body must not exceed 16 KiB");
                        return;
                    }
                }
            }

            JSONObject event = new JSONObject(body.toString());

            Object deviceValue = event.opt("device_id");
            Object scoreValue = event.opt("risk_score");
            Object levelValue = event.opt("risk_level");

            if (!(deviceValue instanceof String)
                    || ((String) deviceValue).trim().isEmpty()
                    || !(scoreValue instanceof Number)
                    || !(levelValue instanceof String)) {
                writeError(response, 400, "INVALID_EVENT",
                    "Required fields: device_id (string), risk_score (number), risk_level (string)");
                return;
            }

            String deviceId = ((String) deviceValue).trim();
            String riskLevel = ((String) levelValue).trim().toUpperCase();
            double score = ((Number) scoreValue).doubleValue();

            if (deviceId.length() > 128
                    || !Double.isFinite(score)
                    || score < 0 || score > 100
                    || score != Math.floor(score)
                    || !("LOW".equals(riskLevel)
                        || "MEDIUM".equals(riskLevel)
                        || "HIGH".equals(riskLevel))) {
                writeError(response, 400, "INVALID_EVENT",
                    "device_id must be at most 128 characters; risk_score must be an integer from 0 to 100; risk_level must be LOW, MEDIUM, or HIGH");
                return;
            }

            JSONObject result = new JSONObject()
                .put("status", "accepted")
                .put("device_id", deviceId)
                .put("risk_score", (int) score)
                .put("risk_level", riskLevel)
                .put("assessment_status", "validated")
                .put("action", "NO_ENFORCEMENT")
                .put("message", "Event validated only; no quarantine or policy changes performed");

            response.setStatus(200);
            response.getWriter().write(result.toString());

        } catch (JSONException e) {
            writeError(response, 400, "INVALID_JSON",
                "Request body must be a valid JSON object");
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "IoT event processing failed", e);
            writeError(response, 500, "INTERNAL_ERROR",
                "The event could not be processed");
        }
    }

    private void writeError(
            HttpServletResponse response,
            int status,
            String code,
            String message) throws Exception {
        response.setStatus(status);
        response.getWriter().write(
            new JSONObject()
                .put("status", "error")
                .put("code", code)
                .put("message", message)
                .toString()
        );
    }
}
