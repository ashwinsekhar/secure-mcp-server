package dev.securemcp.mcp.tools;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * Typed, validated access to the arguments of one tool call.
 *
 * <p>The SDK already checks arguments against each tool's input schema before the tool runs.
 * This is the second line: the tools must stay safe if called some other way (as in unit
 * tests), and its messages are written for the model to act on.
 */
public final class ToolArguments {

    private final Map<String, Object> values;

    public ToolArguments(Map<String, Object> values, Set<String> allowedNames) {
        this.values = values == null ? Map.of() : values;
        for (String name : this.values.keySet()) {
            if (!allowedNames.contains(name)) {
                throw new ToolArgumentException("Unknown argument '" + truncate(name) + "'. Allowed arguments: "
                        + String.join(", ", new TreeSet<>(allowedNames)) + ".");
            }
        }
    }

    public String requiredString(String name) {
        return optionalString(name).orElseThrow(() -> new ToolArgumentException(
                "Missing required argument '" + name + "'."));
    }

    public Optional<String> optionalString(String name) {
        Object value = values.get(name);
        if (value == null) {
            return Optional.empty();
        }
        if (!(value instanceof String text)) {
            throw new ToolArgumentException("'" + name + "' must be a string.");
        }
        return Optional.of(text);
    }

    /** A required string that must match {@code pattern}; {@code rule} explains the format to the model. */
    public String requiredMatching(String name, Pattern pattern, String rule) {
        String value = requiredString(name);
        requireMatch(name, value, pattern, rule);
        return value;
    }

    public Optional<String> optionalMatching(String name, Pattern pattern, String rule) {
        Optional<String> value = optionalString(name);
        value.ifPresent(v -> requireMatch(name, v, pattern, rule));
        return value;
    }

    public int requiredInt(String name, int min, int max) {
        return optionalLong(name, min, max).map(Long::intValue).orElseThrow(() -> new ToolArgumentException(
                "Missing required argument '" + name + "'."));
    }

    public int optionalInt(String name, int defaultValue, int min, int max) {
        return optionalLong(name, min, max).map(Long::intValue).orElse(defaultValue);
    }

    public Optional<Long> optionalLong(String name, long min, long max) {
        Object value = values.get(name);
        if (value == null) {
            return Optional.empty();
        }
        long number = toWholeNumber(name, value);
        if (number < min || number > max) {
            throw new ToolArgumentException("'" + name + "' must be between " + min + " and " + max + ".");
        }
        return Optional.of(number);
    }

    // JSON has one number type: 5, 5.0 and 5e0 are the same integer, 5.5 is not.
    private static long toWholeNumber(String name, Object value) {
        ToolArgumentException notWhole = new ToolArgumentException("'" + name + "' must be a whole number.");
        try {
            return switch (value) {
                case Integer i -> i;
                case Long l -> l;
                case Short s -> s;
                case Byte b -> b;
                case BigInteger big -> big.longValueExact();
                case BigDecimal decimal -> decimal.toBigIntegerExact().longValueExact();
                case Double d -> new BigDecimal(d.toString()).toBigIntegerExact().longValueExact();
                case Float f -> new BigDecimal(f.toString()).toBigIntegerExact().longValueExact();
                default -> throw notWhole;
            };
        }
        catch (ArithmeticException | NumberFormatException e) {
            throw notWhole;
        }
    }

    private static void requireMatch(String name, String value, Pattern pattern, String rule) {
        if (!pattern.matcher(value).matches()) {
            throw new ToolArgumentException("'" + name + "' " + rule);
        }
    }

    private static String truncate(String text) {
        return text.length() <= 40 ? text : text.substring(0, 40) + "...";
    }
}
