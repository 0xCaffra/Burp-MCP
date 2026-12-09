package dev.caffra.burpmcp.util;

import burp.api.montoya.logging.Logging;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Wraps Burp's {@link Logging} (visible in the extension's Output / Errors tabs)
 * and mirrors each line to a rotating file at {@code $HOME/.burp-mcp/logs/burp-mcp.log}.
 *
 * <p>Rotation is size-based: at {@value #MAX_BYTES} bytes the current log is
 * renamed to {@code burp-mcp.log.1}, pushing any existing {@code .1} to {@code .2}
 * and dropping anything older. Three generations are kept.
 *
 * <p>Writes are serialised on a monitor; a failing file write never breaks a
 * logical log call — it falls back to {@link Logging#logToError}.
 */
public final class BurpMcpLogger {

    private static final long MAX_BYTES = 5L * 1024 * 1024;
    private static final int  KEEP_GENERATIONS = 3;
    private static final DateTimeFormatter TS =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'");

    private final Logging burp;
    private final Path logDir;
    private final Path logFile;
    private final Object fileLock = new Object();
    private boolean fileBroken = false;
    private final CopyOnWriteArrayList<Consumer<String>> listeners = new CopyOnWriteArrayList<>();

    public BurpMcpLogger(Logging burp, Path home) {
        this.burp = burp;
        this.logDir = home.resolve("logs");
        this.logFile = logDir.resolve("burp-mcp.log");
        try {
            Files.createDirectories(logDir);
        } catch (IOException e) {
            burp.logToError("[Burp-MCP] cannot create log directory " + logDir + ": " + e);
            this.fileBroken = true;
        }
    }

    public Path logFile() { return logFile; }

    /** Register a listener invoked with every formatted log line after it is
     *  written. Listeners must be fast and non-throwing (exceptions are
     *  swallowed so one broken listener never kills a tool call). */
    public void addLineListener(Consumer<String> listener) { listeners.add(listener); }
    public void removeLineListener(Consumer<String> listener) { listeners.remove(listener); }

    // --- severities ---------------------------------------------------------

    public void info(String message)  { emit("INFO",  message, false); }
    public void warn(String message)  { emit("WARN",  message, false); }
    public void error(String message) { emit("ERROR", message, true);  }

    /** Compatibility shim so classes that still hold onto a raw {@link Logging}
     *  mental model keep working. */
    public void logToOutput(String message) { info(message); }
    public void logToError(String message)  { error(message); }

    // --- tool-call helpers --------------------------------------------------

    public void toolCallStart(String tool, String argsPreview) {
        info("[tool] " + tool + " start  args=" + argsPreview);
    }

    public void toolCallOk(String tool, long durationMs, String summary) {
        info(String.format("[tool] %s ok (%dms)  %s", tool, durationMs, summary));
    }

    public void toolCallErr(String tool, long durationMs, String error) {
        warn(String.format("[tool] %s err (%dms)  %s", tool, durationMs, error));
    }

    public void authFail(String reason, String remoteAddr, String tokenPrefix, String expectedPrefix) {
        warn(String.format("[auth] failed: %s  from=%s  presented_prefix=%s  expected_prefix=%s",
                reason, remoteAddr, tokenPrefix, expectedPrefix));
    }

    // --- internals ----------------------------------------------------------

    private void emit(String level, String message, boolean toError) {
        String line = line(level, message);
        if (toError) burp.logToError(line); else burp.logToOutput(line);
        if (!fileBroken) {
            synchronized (fileLock) {
                try {
                    rotateIfNeeded();
                    Files.writeString(logFile, line + System.lineSeparator(),
                            StandardOpenOption.CREATE,
                            StandardOpenOption.APPEND);
                } catch (IOException e) {
                    fileBroken = true;
                    burp.logToError("[Burp-MCP] disabling file log: " + e);
                }
            }
        }
        for (Consumer<String> l : listeners) {
            try { l.accept(line); } catch (Exception ignored) {}
        }
    }

    private void rotateIfNeeded() throws IOException {
        if (!Files.exists(logFile)) return;
        if (Files.size(logFile) < MAX_BYTES) return;
        for (int i = KEEP_GENERATIONS; i >= 1; i--) {
            Path src = i == 1 ? logFile : logDir.resolve("burp-mcp.log." + (i - 1));
            Path dst = logDir.resolve("burp-mcp.log." + i);
            if (Files.exists(src)) {
                Files.move(src, dst, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }
        }
    }

    private static String line(String level, String message) {
        String ts = ZonedDateTime.now(ZoneOffset.UTC).format(TS);
        String m = message == null ? "" : message.replace('\n', ' ');
        return ts + " " + pad(level) + " [burp-mcp] " + m;
    }

    private static String pad(String level) {
        return (level + "    ").substring(0, 5);
    }
}
