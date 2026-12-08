package dev.securemcp.mcp.tools;

/**
 * A tool argument is missing or invalid. Its message goes back to the model as a tool
 * error, so it must say how to fix the call and must not echo arbitrary input.
 */
public class ToolArgumentException extends RuntimeException {

    public ToolArgumentException(String message) {
        super(message);
    }
}
