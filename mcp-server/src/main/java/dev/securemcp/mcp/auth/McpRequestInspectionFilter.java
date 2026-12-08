package dev.securemcp.mcp.auth;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads the JSON-RPC body of every POST to /mcp before authorization, so the required scope
 * is decided from what the server will actually execute (docs/adr/0007).
 *
 * <p>The Mcp-Method and Mcp-Name headers exist so that infrastructure can route without
 * parsing bodies, but they are client-controlled. If the scope check trusted Mcp-Name, a
 * client could send {@code Mcp-Name: search_items} with a reserve_stock body and pass with a
 * read-only token. So the body decides, and a header that disagrees with it is rejected with
 * 400 here, before the request goes any further.
 *
 * <p>The parser is stricter than the MCP SDK's: duplicate keys and trailing content are
 * rejected, so the two parsers cannot read different tool names from one body (with
 * duplicate keys, "first wins" in one parser and "last wins" in another would be a bypass).
 */
class McpRequestInspectionFilter extends OncePerRequestFilter {

    /**
     * The body is read before authentication, for anyone who asks, so it is kept small: 64 KiB
     * is far above any real request to these tools (their arguments are a few hundred bytes).
     */
    static final int MAX_BODY_BYTES = 64 * 1024;

    // JSON-RPC 2.0 error codes.
    static final int PARSE_ERROR = -32700;
    static final int INVALID_REQUEST = -32600;
    static final int INVALID_PARAMS = -32602;

    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private final String mcpPath;

    McpRequestInspectionFilter(String mcpPath) {
        this.mcpPath = mcpPath;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !(HttpMethod.POST.matches(request.getMethod()) && mcpPath.equals(pathWithinApplication(request)));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (request.getContentLengthLong() > MAX_BODY_BYTES) {
            response.sendError(HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE);
            return;
        }
        byte[] body = request.getInputStream().readNBytes(MAX_BODY_BYTES + 1);
        if (body.length > MAX_BODY_BYTES) {
            response.sendError(HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE);
            return;
        }

        Object parsed;
        try {
            parsed = JSON.readValue(body, Object.class);
        }
        catch (JacksonException e) {
            reject(response, null, PARSE_ERROR, "Parse error: the body must be one well-formed JSON object "
                    + "without duplicate keys");
            return;
        }
        if (!(parsed instanceof Map<?, ?> message)) {
            reject(response, null, INVALID_REQUEST, "Invalid request: expected a single JSON-RPC object "
                    + "(batches are not supported)");
            return;
        }
        Object id = message.get("id");
        Object rawMethod = message.get("method");
        if (rawMethod != null && !(rawMethod instanceof String)) {
            reject(response, id, INVALID_REQUEST, "Invalid request: 'method' must be a string");
            return;
        }
        String method = (String) rawMethod;

        String toolName = null;
        if (McpCall.TOOLS_CALL.equals(method)) {
            if (!(message.get("params") instanceof Map<?, ?> params) || !(params.get("name") instanceof String name)) {
                reject(response, id, INVALID_PARAMS, "Invalid params: tools/call needs params.name as a string");
                return;
            }
            toolName = name;
        }

        String methodHeader = request.getHeader("Mcp-Method");
        if (methodHeader != null && !methodHeader.equals(method)) {
            reject(response, id, INVALID_REQUEST, "Mcp-Method header does not match the request body");
            return;
        }
        String nameHeader = request.getHeader("Mcp-Name");
        if (toolName != null && nameHeader != null && !nameHeader.equals(toolName)) {
            reject(response, id, INVALID_REQUEST, "Mcp-Name header does not match the tool name in the request body");
            return;
        }

        request.setAttribute(McpCall.ATTRIBUTE, new McpCall(method, toolName));
        chain.doFilter(new CachedBodyRequest(request, body), response);
    }

    private static void reject(HttpServletResponse response, Object id, int code, String message) throws IOException {
        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("jsonrpc", "2.0");
        // Echo the id only if it is a valid JSON-RPC id; never reflect arbitrary structures.
        envelope.put("id", id instanceof String || id instanceof Number ? id : null);
        envelope.put("error", Map.of("code", code, "message", message));
        response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getOutputStream().write(JSON.writeValueAsBytes(envelope));
    }

    private static String pathWithinApplication(HttpServletRequest request) {
        return request.getRequestURI().substring(request.getContextPath().length());
    }

    /** The request with its already-read body available again for the MCP transport. */
    private static final class CachedBodyRequest extends HttpServletRequestWrapper {

        private final byte[] body;

        CachedBodyRequest(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
        }

        @Override
        public ServletInputStream getInputStream() {
            InputStream in = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                @Override
                public int read() throws IOException {
                    return in.read();
                }

                @Override
                public int read(byte[] b, int off, int len) throws IOException {
                    return in.read(b, off, len);
                }

                @Override
                public boolean isFinished() {
                    return available() == 0;
                }

                @Override
                public int available() {
                    try {
                        return in.available();
                    }
                    catch (IOException e) {
                        return 0;
                    }
                }

                @Override
                public boolean isReady() {
                    return true;
                }

                @Override
                public void setReadListener(ReadListener listener) {
                    throw new UnsupportedOperationException("synchronous reads only");
                }
            };
        }

        @Override
        public BufferedReader getReader() {
            return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8));
        }

        @Override
        public int getContentLength() {
            return body.length;
        }

        @Override
        public long getContentLengthLong() {
            return body.length;
        }
    }
}
