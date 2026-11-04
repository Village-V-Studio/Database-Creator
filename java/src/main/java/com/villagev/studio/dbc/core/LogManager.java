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
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import org.jline.reader.LineReader;

public class LogManager {
    private static final File LOG_DIR = new File("logs");
    private static final File LATEST_LOG = new File(LOG_DIR, "latest.log");
    private static final Object LOG_LOCK = new Object();
    private static volatile LineReader activeLineReader;
    private static volatile Thread mainThread;
    private static FileOutputStream activeFileOut;
    private static volatile String currentLogLevel = "warn";
    private static volatile LocalDate currentLogDate;
    private static volatile boolean logsEnabled = false;

    public static void setLineReader(LineReader reader) {
        activeLineReader = reader;
    }

    public static void setLogLevel(String level) {
        if (level != null && !level.isBlank()) {
            currentLogLevel = level.trim().toLowerCase();
            System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", currentLogLevel);
        }
    }

    public static boolean isDebug() {
        return "debug".equals(currentLogLevel);
    }

    public static void debug(String message) {
        if (isDebug()) {
            System.out.println("[DEBUG] " + message);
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
        logsEnabled = enableLogs;
        if (!enableLogs) {
            return;
        }
        if (!LOG_DIR.exists()) {
            LOG_DIR.mkdirs();
        }
        synchronized (LOG_LOCK) {
            rotateIfNewDay();
            try {
                currentLogDate = LocalDate.now();
                activeFileOut = new FileOutputStream(LATEST_LOG, true);
                if (LATEST_LOG.exists() && LATEST_LOG.length() > 0) {
                    String separator = "\n============================================================\n" +
                            "  NEW SESSION STARTED AT: "
                            + LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")) + "\n" +
                            "============================================================\n";
                    activeFileOut.write(separator.getBytes(StandardCharsets.UTF_8));
                }
                PrintStream consoleOut = System.out;
                PrintStream consoleErr = System.err;
                OutputStream dualOut = new DualOutputStream(consoleOut);
                System.setOut(new PrintStream(dualOut, true, StandardCharsets.UTF_8));
                OutputStream dualErr = new DualOutputStream(consoleErr);
                System.setErr(new PrintStream(dualErr, true, StandardCharsets.UTF_8));
            } catch (Exception e) {
                System.err.println("Failed to initialize file logger: " + e.getMessage());
            }
        }
    }

    public static void init(boolean enableLogs) {
        init(enableLogs, "warn");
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
        } catch (Exception e) {
            System.err.println("Failed to rotate logs: " + e.getMessage());
        }
    }

    private static class DualOutputStream extends OutputStream {
        private final OutputStream consoleOut;
        private final ThreadLocal<ByteArrayOutputStream> threadBuffer = ThreadLocal
                .withInitial(ByteArrayOutputStream::new);
        private final ThreadLocal<Boolean> bypassing = ThreadLocal.withInitial(() -> false);

        public DualOutputStream(OutputStream consoleOut) {
            this.consoleOut = consoleOut;
        }

        @Override
        public void write(int b) throws IOException {
            if (bypassing.get()) {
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
                        pending.reset();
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
            if (bypassing.get()) {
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
                        pending.reset();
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
            buffer.reset();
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
