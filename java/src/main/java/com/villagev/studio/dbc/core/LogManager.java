package com.villagev.studio.dbc.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import org.jline.reader.LineReader;

public class LogManager {
    private static final File LOG_DIR = new File("logs");
    private static final File LATEST_LOG = new File(LOG_DIR, "latest.log");
    private static final ZoneId INITIAL_SYSTEM_ZONE = ZoneId.systemDefault();
    private static final Object LOG_LOCK = new Object();
    private static final Map<String, Integer> LEVEL_WEIGHTS = Map.of(
            "debug", 10,
            "info", 20,
            "warn", 30,
            "warning", 30,
            "error", 40);

    private static volatile LineReader activeLineReader;
    private static volatile Thread mainThread;
    private static FileOutputStream activeFileOut;
    private static PrintStream originalOut;
    private static PrintStream originalErr;
    private static DualOutputStream dualOutStream;
    private static DualOutputStream dualErrStream;
    private static volatile String currentLogLevel = "warn";
    private static volatile LocalDate currentLogDate;
    private static volatile boolean logsEnabled = false;
    private static volatile boolean localTimeZoneConfigured = true;

    public static ZoneId resolveZoneId(String configuredTimeZone) {
        if (configuredTimeZone == null || configuredTimeZone.isBlank()
                || configuredTimeZone.trim().equalsIgnoreCase("local")) {
            return INITIAL_SYSTEM_ZONE;
        }
        return ZoneId.of(configuredTimeZone.trim());
    }

    public static ZoneId applyTimeZone(String configuredTimeZone) {
        ZoneId zoneId = resolveZoneId(configuredTimeZone);
        TimeZone.setDefault(TimeZone.getTimeZone(zoneId));
        localTimeZoneConfigured = configuredTimeZone == null || configuredTimeZone.isBlank()
                || configuredTimeZone.trim().equalsIgnoreCase("local");
        return zoneId;
    }

    public static boolean isLocalTimeZoneConfigured() {
        return localTimeZoneConfigured;
    }

    public static String getMariadbTimezoneArg() {
        ZoneId zone = ZoneId.systemDefault();
        String id = zone.getId();
        boolean isFixedOffset = id.startsWith("+") || id.startsWith("-")
                || id.startsWith("GMT+") || id.startsWith("GMT-")
                || id.startsWith("UTC+") || id.startsWith("UTC-")
                || id.startsWith("UT+") || id.startsWith("UT-");
        if ((BinaryManager.isWindows() && !localTimeZoneConfigured) || isFixedOffset) {
            int totalSeconds = zone.getRules().getOffset(Instant.now()).getTotalSeconds();
            int totalMin = totalSeconds / 60;
            char sign = totalMin >= 0 ? '+' : '-';
            int absMin = Math.abs(totalMin);
            return String.format(Locale.ROOT, "--default-time-zone=%c%02d:%02d", sign, absMin / 60, absMin % 60);
        }
        return null;
    }

    public static void configureProcessTimezone(Map<String, String> env) {
        if (env == null || BinaryManager.isWindows() || localTimeZoneConfigured || getMariadbTimezoneArg() != null) {
            return;
        }
        env.put("TZ", ZoneId.systemDefault().getId());
    }

    public static void setLineReader(LineReader reader) {
        activeLineReader = reader;
    }

    public static void setLogLevel(String level) {
        if (level != null && !level.isBlank()) {
            currentLogLevel = level.trim().toLowerCase(Locale.ROOT);
            System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", currentLogLevel);
        }
    }

    private static int currentWeight() {
        return LEVEL_WEIGHTS.getOrDefault(currentLogLevel, 30);
    }

    public static boolean isDebug() {
        return currentWeight() <= 10;
    }

    public static void debug(String message) {
        if (currentWeight() <= 10) {
            System.out.println("[DEBUG] " + message);
        }
    }

    public static void info(String message) {
        if (currentWeight() <= 20) {
            System.out.println("[INFO] " + message);
        }
    }

    public static void warn(String message) {
        if (currentWeight() <= 30) {
            System.out.println("[WARN] " + message);
        }
    }

    public static void error(String message) {
        if (currentWeight() <= 40) {
            System.err.println("[ERROR] " + message);
        }
    }

    public static void logCommand(String cmdLine) {
        synchronized (LOG_LOCK) {
            ensureDailyRotationLocked();
            if (activeFileOut != null) {
                try {
                    activeFileOut.write(("> " + cmdLine + "\n").getBytes(StandardCharsets.UTF_8));
                    activeFileOut.flush();
                } catch (IOException ignored) {
                }
            }
        }
    }

    public static void init(boolean enableLogs, String logLevel) {
        mainThread = Thread.currentThread();
        setLogLevel(logLevel);
        synchronized (LOG_LOCK) {
            logsEnabled = enableLogs;
            if (!enableLogs) {
                return;
            }
            enableFileLoggingLocked();
        }
    }

    public static void init(boolean enableLogs) {
        init(enableLogs, "warn");
    }

    public static void updateConfig(boolean enableLogs, String logLevel) {
        setLogLevel(logLevel);
        synchronized (LOG_LOCK) {
            logsEnabled = enableLogs;
            if (enableLogs) {
                if (activeFileOut == null) {
                    enableFileLoggingLocked();
                }
            } else {
                closeFileAndRestoreStreamsLocked();
            }
        }
    }

    public static void close() {
        synchronized (LOG_LOCK) {
            logsEnabled = false;
            closeFileAndRestoreStreamsLocked();
        }
    }

    private static void enableFileLoggingLocked() {
        if (activeFileOut != null) {
            return;
        }
        if (!LOG_DIR.exists()) {
            LOG_DIR.mkdirs();
        }
        SecurityUtils.secureDirectory(LOG_DIR.toPath());
        rotateIfNewDay();
        try {
            currentLogDate = LocalDate.now();
            boolean hadContent = LATEST_LOG.exists() && LATEST_LOG.length() > 0;
            activeFileOut = new FileOutputStream(LATEST_LOG, true);
            SecurityUtils.secureFile(LATEST_LOG.toPath());
            if (hadContent) {
                String separator = "\n============================================================\n" +
                        "  NEW SESSION STARTED AT: "
                        + LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")) + "\n" +
                        "============================================================\n";
                activeFileOut.write(separator.getBytes(StandardCharsets.UTF_8));
            }
            if (originalOut == null) {
                originalOut = System.out;
            }
            if (originalErr == null) {
                originalErr = System.err;
            }
            dualOutStream = new DualOutputStream(originalOut);
            System.setOut(new PrintStream(dualOutStream, true, StandardCharsets.UTF_8));
            dualErrStream = new DualOutputStream(originalErr);
            System.setErr(new PrintStream(dualErrStream, true, StandardCharsets.UTF_8));
        } catch (Exception e) {
            System.err.println("Failed to initialize file logger: " + e.getMessage());
        }
    }

    private static void closeFileAndRestoreStreamsLocked() {
        if (dualOutStream != null) {
            dualOutStream.clearCurrentThreadLocals();
        }
        if (dualErrStream != null) {
            dualErrStream.clearCurrentThreadLocals();
        }
        if (originalOut != null) {
            System.setOut(originalOut);
        }
        if (originalErr != null) {
            System.setErr(originalErr);
        }
        dualOutStream = null;
        dualErrStream = null;
        if (activeFileOut != null) {
            try {
                activeFileOut.flush();
                activeFileOut.close();
            } catch (Exception ignored) {
            }
            activeFileOut = null;
        }
    }

    private static void ensureDailyRotationLocked() {
        if (!logsEnabled || activeFileOut == null) {
            return;
        }
        LocalDate today = LocalDate.now();
        if (currentLogDate != null && !currentLogDate.equals(today)) {
            try {
                activeFileOut.flush();
                activeFileOut.close();
            } catch (Exception ignored) {
            }
            activeFileOut = null;
            rotateArchiveForDate(currentLogDate);
            try {
                currentLogDate = today;
                activeFileOut = new FileOutputStream(LATEST_LOG, true);
                SecurityUtils.secureFile(LATEST_LOG.toPath());
            } catch (Exception ignored) {
            }
        }
    }

    private static void rotateIfNewDay() {
        if (!LATEST_LOG.exists())
            return;
        try {
            long lastMod = LATEST_LOG.lastModified();
            LocalDate lastModDate = java.time.Instant.ofEpochMilli(lastMod)
                    .atZone(java.time.ZoneId.systemDefault()).toLocalDate();
            LocalDate today = LocalDate.now();
            if (!lastModDate.equals(today)) {
                rotateArchiveForDate(lastModDate);
            }
        } catch (Exception e) {
            System.err.println("Failed to rotate logs: " + e.getMessage());
        }
    }

    private static void rotateArchiveForDate(LocalDate date) {
        if (!LATEST_LOG.exists())
            return;
        try {
            String dateStr = date.format(DateTimeFormatter.ofPattern("yyyy-MM-dd"));
            File archiveLog = new File(LOG_DIR, dateStr + ".log");
            int counter = 1;
            while (archiveLog.exists()) {
                archiveLog = new File(LOG_DIR, dateStr + "_" + counter + ".log");
                counter++;
            }
            Files.move(LATEST_LOG.toPath(), archiveLog.toPath(), StandardCopyOption.REPLACE_EXISTING);
            SecurityUtils.secureFile(archiveLog.toPath());
        } catch (Exception e) {
            System.err.println("Failed to rotate logs: " + e.getMessage());
        }
    }

    private static class DualOutputStream extends OutputStream {
        private static final int MAX_LINE_BUFFER_CAPACITY = 8192;
        private final OutputStream consoleOut;
        private final ThreadLocal<ByteArrayOutputStream> threadBuffer = ThreadLocal
                .withInitial(ByteArrayOutputStream::new);
        private final ThreadLocal<Boolean> bypassing = ThreadLocal.withInitial(() -> false);

        public DualOutputStream(OutputStream consoleOut) {
            this.consoleOut = consoleOut;
        }

        public void clearCurrentThreadLocals() {
            threadBuffer.remove();
            bypassing.remove();
        }

        private static void resetOrShrinkBuffer(ThreadLocal<ByteArrayOutputStream> tl, ByteArrayOutputStream buf) {
            if (buf.size() > MAX_LINE_BUFFER_CAPACITY) {
                tl.remove();
            } else {
                buf.reset();
            }
        }

        @Override
        public void write(int b) throws IOException {
            if (Boolean.TRUE.equals(bypassing.get())) {
                synchronized (LOG_LOCK) {
                    consoleOut.write(b);
                }
                return;
            }
            LineReader reader = activeLineReader;
            if (reader != null && reader.isReading() && Thread.currentThread() != mainThread) {
                if (b == '\n') {
                    flushLine(reader);
                } else if (b != '\r') {
                    threadBuffer.get().write(b);
                }
            } else {
                ByteArrayOutputStream pending = threadBuffer.get();
                synchronized (LOG_LOCK) {
                    ensureDailyRotationLocked();
                    if (pending.size() > 0) {
                        byte[] pendingBytes = pending.toByteArray();
                        resetOrShrinkBuffer(threadBuffer, pending);
                        if (activeFileOut != null) {
                            activeFileOut.write(pendingBytes);
                        }
                        consoleOut.write(pendingBytes);
                    }
                    if (activeFileOut != null) {
                        activeFileOut.write(b);
                    }
                    consoleOut.write(b);
                }
            }
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            if (Boolean.TRUE.equals(bypassing.get())) {
                synchronized (LOG_LOCK) {
                    consoleOut.write(b, off, len);
                }
                return;
            }
            LineReader reader = activeLineReader;
            if (reader != null && reader.isReading() && Thread.currentThread() != mainThread) {
                for (int i = off; i < off + len; i++) {
                    write(b[i] & 0xFF);
                }
            } else {
                ByteArrayOutputStream pending = threadBuffer.get();
                synchronized (LOG_LOCK) {
                    ensureDailyRotationLocked();
                    if (pending.size() > 0) {
                        byte[] pendingBytes = pending.toByteArray();
                        resetOrShrinkBuffer(threadBuffer, pending);
                        if (activeFileOut != null) {
                            activeFileOut.write(pendingBytes);
                        }
                        consoleOut.write(pendingBytes);
                    }
                    if (activeFileOut != null) {
                        activeFileOut.write(b, off, len);
                    }
                    consoleOut.write(b, off, len);
                }
            }
        }

        private void flushLine(LineReader reader) throws IOException {
            ByteArrayOutputStream buffer = threadBuffer.get();
            String line = buffer.toString(StandardCharsets.UTF_8);
            resetOrShrinkBuffer(threadBuffer, buffer);
            synchronized (LOG_LOCK) {
                ensureDailyRotationLocked();
                if (activeFileOut != null) {
                    activeFileOut.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                    activeFileOut.flush();
                }
                bypassing.set(true);
                try {
                    reader.printAbove(line);
                } catch (Exception e) {
                    consoleOut.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                } finally {
                    bypassing.set(false);
                }
            }
        }

        @Override
        public void flush() throws IOException {
            synchronized (LOG_LOCK) {
                if (activeFileOut != null)
                    activeFileOut.flush();
                consoleOut.flush();
            }
        }

        @Override
        public void close() throws IOException {
            synchronized (LOG_LOCK) {
                if (activeFileOut != null)
                    activeFileOut.close();
                consoleOut.close();
            }
        }
    }
}
