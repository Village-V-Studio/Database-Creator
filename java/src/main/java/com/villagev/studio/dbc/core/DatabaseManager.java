package com.villagev.studio.dbc.core;

import java.io.BufferedWriter;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStreamWriter;
import java.io.RandomAccessFile;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import com.villagev.studio.dbc.config.AppConfig;
import com.villagev.studio.dbc.config.DatabaseConfig;

public final class DatabaseManager {
    public record ClientTarget(List<String> transportArgs, Path sslCa, boolean verifyServerCert) {
    }

    private static final long MAX_ERROR_LOG_BYTES = 10L * 1024L * 1024L;
    public static final String INIT_MARKER_NAME = ".dbc_initializing";
    public static final String MANAGED_USER_MARKER_NAME = ".dbc_managed_user";

    private final Map<String, Process> activeProcesses = new ConcurrentHashMap<>();
    private final Map<String, Long> activePgPids = new ConcurrentHashMap<>();
    private final Map<String, DatabaseConfig> activeConfigs = new ConcurrentHashMap<>();
    private final Map<String, Path> activeCaPaths = new ConcurrentHashMap<>();
    private final Map<String, TlsManager.TlsBundle> activeTlsBundles = new ConcurrentHashMap<>();
    private final Map<String, List<String>> activeTlsFingerprints = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Object> dbLocks = new ConcurrentHashMap<>();
    private final Object portCheckLock = new Object();
    private final Map<Integer, String> startingPorts = new ConcurrentHashMap<>();
    private final File databasesDir = new File("databases");
    private final File binariesDir;
    private volatile File redisBinariesDir;
    private volatile File postgresBinariesDir;
    private final TlsManager tlsManager;
    private final ScheduledExecutorService watchdogExecutor = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "dbc-watchdog");
        t.setDaemon(true);
        return t;
    });
    private volatile boolean stopping = false;

    public DatabaseManager() {
        this(null);
    }

    public DatabaseManager(AppConfig appConfig) {
        if (!databasesDir.exists()) {
            databasesDir.mkdirs();
        }
        SecurityUtils.secureDirectory(databasesDir.toPath());
        this.tlsManager = new TlsManager(Path.of("certs"), databasesDir.toPath());
        this.binariesDir = BinaryManager.resolveBinariesDir(new File("mariaDB_binaries"));
        boolean shouldEnsureMariaDb = appConfig == null
                || appConfig.getDatabases() == null
                || appConfig.getDatabases().isEmpty()
                || appConfig.getDatabases().values().stream().anyMatch(DatabaseConfig::isMariaDb);
        if (shouldEnsureMariaDb) {
            BinaryManager.ensureBinaries(this.binariesDir);
        }
        cleanupZombies();
        startWatchdog();
    }

    private File getOrResolveRedisBinariesDir() {
        synchronized (portCheckLock) {
            if (redisBinariesDir == null) {
                redisBinariesDir = RedisEngine.resolveBinariesDir(new File("redis_binaries"));
            }
            return redisBinariesDir;
        }
    }

    public File getPostgresBinariesDir() {
        synchronized (portCheckLock) {
            if (postgresBinariesDir == null) {
                postgresBinariesDir = PostgresEngine.resolveBinariesDir(new File("postgres_binaries"));
            }
            return postgresBinariesDir;
        }
    }

    public File getDatabasesDir() {
        return databasesDir.getAbsoluteFile();
    }

    public static String normalizeBindAddress(String configuredIp) {
        if (configuredIp == null || configuredIp.isBlank()) {
            return "127.0.0.1";
        }
        String ip = configuredIp.trim();
        if (ip.startsWith("[") && ip.endsWith("]") && ip.length() > 2) {
            ip = ip.substring(1, ip.length() - 1).trim();
        }
        return ip.isEmpty() ? "127.0.0.1" : ip;
    }

    public static String resolveConnectHost(String configuredIp) {
        String ip = normalizeBindAddress(configuredIp);
        if (ip.equals("0.0.0.0") || ip.equals("%") || ip.equals("localhost") || ip.equals("127.0.0.1")) {
            return "127.0.0.1";
        }
        if (ip.equals("::") || ip.equals("::1")) {
            return "::1";
        }
        return ip;
    }

    private Map<Long, Path> collectPidFiles() {
        Map<Long, Path> pidFiles = new java.util.HashMap<>();
        long myPid = ProcessHandle.current().pid();
        File[] subDirs = databasesDir.listFiles();
        if (subDirs == null) {
            return pidFiles;
        }
        for (File sub : subDirs) {
            Path subPath = sub.toPath();
            if (Files.isSymbolicLink(subPath) || !sub.isDirectory()) {
                continue;
            }
            for (String fname : new String[] { "redis.pid", "mysql.pid", "postmaster.pid" }) {
                Path pf = subPath.resolve(fname);
                if (Files.isSymbolicLink(pf)
                        || !Files.isRegularFile(pf, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                try {
                    String raw = Files.readString(pf, StandardCharsets.UTF_8).trim();
                    String firstLine = raw.isEmpty() ? "" : raw.split("\\R", 2)[0].trim();
                    if (!firstLine.chars().allMatch(Character::isDigit) || firstLine.isEmpty()) {
                        continue;
                    }
                    long pid = Long.parseLong(firstLine);
                    if (pid > 1 && pid != myPid) {
                        var ph = ProcessHandle.of(pid);
                        if (ph.isPresent() && ph.get().isAlive()) {
                            pidFiles.put(pid, pf);
                        } else if (!"postmaster.pid".equals(fname)) {
                            Files.deleteIfExists(pf);
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        }
        return pidFiles;
    }

    private static String normalizePathLower(Path p) {
        try {
            return p.toRealPath().toString().replace("\\", "/").toLowerCase(Locale.ROOT);
        } catch (IOException e) {
            return p.toAbsolutePath().normalize().toString().replace("\\", "/").toLowerCase(Locale.ROOT);
        }
    }

    private void cleanupZombies() {
        String exactBinPath = normalizePathLower(binariesDir.toPath());
        String exactRedisBinPath = normalizePathLower(Path.of("redis_binaries"));
        String exactPgBinPath = normalizePathLower(Path.of("postgres_binaries"));
        String exactDataPath = normalizePathLower(databasesDir.toPath());
        Map<Long, Path> pidFiles = collectPidFiles();
        long myPid = ProcessHandle.current().pid();
        LogManager.debug("Scanning for orphaned database processes matching: " + exactDataPath);
        List<ProcessHandle> orphans = new ArrayList<>();
        ProcessHandle.allProcesses().forEach(p -> {
            if (p.pid() == myPid) {
                return;
            }
            String cmd = p.info().command().orElse("");
            String normalizedCmd = cmd.replace("\\", "/").toLowerCase(Locale.ROOT);
            String cmdLineRaw = p.info().commandLine().orElse("");
            String cmdLine = cmdLineRaw.replace("\\", "/").toLowerCase(Locale.ROOT);
            boolean isDbBinary = normalizedCmd.endsWith("/mysqld")
                    || normalizedCmd.endsWith("/mysqld.exe")
                    || normalizedCmd.endsWith("/mariadbd")
                    || normalizedCmd.endsWith("/mariadbd.exe")
                    || normalizedCmd.endsWith("/redis-server")
                    || normalizedCmd.endsWith("/redis-server.exe")
                    || normalizedCmd.endsWith("/valkey-server")
                    || normalizedCmd.endsWith("/valkey-server.exe")
                    || normalizedCmd.endsWith("/postgres")
                    || normalizedCmd.endsWith("/postgres.exe");
            if (!isDbBinary && normalizedCmd.isEmpty() && !cmdLine.isEmpty()) {
                isDbBinary = cmdLine.contains("mysqld")
                        || cmdLine.contains("mariadbd")
                        || cmdLine.contains("redis-server")
                        || cmdLine.contains("valkey-server")
                        || cmdLine.contains("postgres");
            }
            if (!isDbBinary) {
                return;
            }

            boolean matchesOurData = cmdLine.contains(exactDataPath + "/")
                    || cmdLine.contains(exactDataPath + " ")
                    || cmdLine.endsWith(exactDataPath);
            boolean matchesOurBin = cmdLine.isEmpty() && (normalizedCmd.contains(exactBinPath + "/")
                    || normalizedCmd.equals(exactBinPath)
                    || normalizedCmd.contains(exactRedisBinPath + "/")
                    || normalizedCmd.equals(exactRedisBinPath)
                    || normalizedCmd.contains(exactPgBinPath + "/")
                    || normalizedCmd.equals(exactPgBinPath));

            String procCwd = null;
            boolean matchesProcCwd = false;
            try {
                Path cwdLink = Path.of("/proc/" + p.pid() + "/cwd");
                if (Files.isSymbolicLink(cwdLink)) {
                    procCwd = Files.readSymbolicLink(cwdLink).toAbsolutePath().normalize()
                            .toString().replace("\\", "/").toLowerCase(Locale.ROOT);
                    if (procCwd.equals(exactDataPath) || procCwd.startsWith(exactDataPath + "/")) {
                        matchesProcCwd = true;
                    }
                }
            } catch (Exception ignored) {
                procCwd = null;
            }

            boolean matchesPidFile = false;
            if (pidFiles.containsKey(p.pid())) {
                if (procCwd == null) {
                    matchesPidFile = true;
                } else if (procCwd.equals(exactDataPath) || procCwd.startsWith(exactDataPath + "/")
                        || procCwd.equals(exactBinPath) || procCwd.startsWith(exactBinPath + "/")) {
                    matchesPidFile = true;
                }
            }

            if (matchesOurData || matchesProcCwd || matchesPidFile || matchesOurBin) {
                System.out.println("Cleaning up orphaned database process from previous run: " + p.pid());
                orphans.add(p);
                p.destroy();
            }
        });
        if (!orphans.isEmpty()) {
            try {
                for (int i = 0; i < 6; i++) {
                    boolean anyAlive = false;
                    for (ProcessHandle p : orphans) {
                        if (p.isAlive()) {
                            anyAlive = true;
                            break;
                        }
                    }
                    if (!anyAlive) {
                        break;
                    }
                    Thread.sleep(500);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            for (ProcessHandle p : orphans) {
                if (p.isAlive()) {
                    p.destroyForcibly();
                }
                Path pf = pidFiles.remove(p.pid());
                if (pf != null && !"postmaster.pid".equals(pf.getFileName().toString())) {
                    try {
                        Files.deleteIfExists(pf);
                    } catch (IOException ignored) {
                    }
                }
            }
        }
    }

    public static boolean isPortOpen(String host, int port, int timeoutMs) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), timeoutMs);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    public TlsManager getTlsManager() {
        return tlsManager;
    }

    public DatabaseConfig getActiveConfig(String name) {
        DatabaseConfig cfg = activeConfigs.get(name);
        return cfg != null ? cfg.copy() : null;
    }

    public Path getActiveCaPath(String name) {
        return activeCaPaths.get(name);
    }

    public TlsManager.TlsBundle getActiveTlsBundle(String name) {
        return activeTlsBundles.get(name);
    }

    public boolean hasActiveTlsFilesChanged(String name) {
        List<String> recorded = activeTlsFingerprints.get(name);
        DatabaseConfig cfg = activeConfigs.get(name);
        if (cfg == null || !cfg.isSsl() || recorded == null || recorded.size() != 3) {
            return false;
        }
        List<String> current = readTlsFingerprints(resolveTlsFilePaths(name, cfg));
        return !recorded.equals(current);
    }

    private List<Path> resolveTlsFilePaths(String name, DatabaseConfig cfg) {
        if (!cfg.getSslCa().isBlank() || !cfg.getSslCert().isBlank() || !cfg.getSslKey().isBlank()) {
            return List.of(
                    Path.of(cfg.getSslCa()).toAbsolutePath().normalize(),
                    Path.of(cfg.getSslCert()).toAbsolutePath().normalize(),
                    Path.of(cfg.getSslKey()).toAbsolutePath().normalize());
        }
        return List.of(
                tlsManager.getCaCertPath(),
                tlsManager.getDbServerCertPath(name),
                tlsManager.getDbServerKeyPath(name));
    }

    private static List<String> readTlsFingerprints(List<Path> paths) {
        List<String> out = new ArrayList<>(paths.size());
        for (int i = 0; i < paths.size(); i++) {
            Path p = paths.get(i);
            try {
                if (i < 2) {
                    byte[] data = Files.readAllBytes(p);
                    MessageDigest md = MessageDigest.getInstance("SHA-256");
                    out.add(HexFormat.of().formatHex(md.digest(data)));
                } else {
                    out.add(Files.getLastModifiedTime(p).toMillis() + ":" + Files.size(p));
                }
            } catch (Exception e) {
                out.add("missing");
            }
        }
        return out;
    }

    public ClientTarget resolveInternalClientTarget(String name, DatabaseConfig config, Path overrideCaPath) {
        if (!BinaryManager.isWindows() && name != null && !name.isBlank()) {
            try {
                Path socketPath = SecurityUtils.resolveUnixSocketPath(config.getPort(), name);
                if (Files.exists(socketPath)) {
                    return new ClientTarget(
                            List.of("--protocol=socket", "--socket=" + socketPath.toAbsolutePath()),
                            null,
                            true);
                }
            } catch (Exception ignored) {
            }
        }
        String host = resolveConnectHost(config.getIp());
        Path caPath = null;
        if (config.isSsl()) {
            if (overrideCaPath != null) {
                caPath = overrideCaPath;
            } else if (activeCaPaths.containsKey(name)) {
                caPath = activeCaPaths.get(name);
            } else if (!config.getSslCa().isBlank()) {
                caPath = Path.of(config.getSslCa()).toAbsolutePath().normalize();
            } else {
                caPath = tlsManager.getCaCertPath();
            }
        }
        return new ClientTarget(
                List.of("--protocol=tcp", "-h", host, "--port=" + config.getPort()),
                caPath,
                false);
    }

    private boolean checkDatabaseResponsiveOnce(String name, DatabaseConfig config, Path overrideCaPath) {
        return checkDatabaseResponsiveOnce(name, config, overrideCaPath, null);
    }

    private boolean checkDatabaseResponsiveOnce(String name, DatabaseConfig config, Path overrideCaPath,
            TlsManager.TlsBundle overrideTlsBundle) {
        if (config.isRedisFamily()) {
            TlsManager.TlsBundle bundle = overrideTlsBundle != null ? overrideTlsBundle : activeTlsBundles.get(name);
            Path caPath = overrideCaPath != null ? overrideCaPath : activeCaPaths.get(name);
            return RedisEngine.ping(name, config, bundle, caPath);
        }
        if (config.isPostgres()) {
            TlsManager.TlsBundle bundle = overrideTlsBundle != null ? overrideTlsBundle : activeTlsBundles.get(name);
            Path caPath = overrideCaPath != null ? overrideCaPath : activeCaPaths.get(name);
            return PostgresEngine.ping(name, config, bundle, caPath);
        }
        String host = resolveConnectHost(config.getIp());
        String osExt = BinaryManager.isWindows() ? ".exe" : "";
        File mysqladmin = new File(new File(binariesDir, "bin"), "mysqladmin" + osExt);
        if (!mysqladmin.exists()) {
            mysqladmin = new File(new File(binariesDir, "bin"), "mariadb-admin" + osExt);
        }
        if (mysqladmin.exists()) {
            Path myCnf = null;
            try {
                ClientTarget target = resolveInternalClientTarget(name, config, overrideCaPath);
                List<String> cmd = new ArrayList<>();
                cmd.add(mysqladmin.getAbsolutePath());
                if (target.sslCa() != null) {
                    myCnf = SecurityUtils.createSecureTempFile("dbc_ping_", ".cnf");
                    SecurityUtils.writeMyCnf(myCnf, null, target.sslCa(), target.verifyServerCert());
                    cmd.add("--defaults-file=" + myCnf.toAbsolutePath());
                } else {
                    cmd.add("--no-defaults");
                }
                cmd.add("--connect-timeout=3");
                cmd.addAll(target.transportArgs());
                cmd.add("ping");
                ProcessBuilder pb = new ProcessBuilder(cmd);
                BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                Process p = pb.start();
                boolean finished = p.waitFor(5, TimeUnit.SECONDS);
                if (!finished) {
                    p.destroyForcibly();
                    return false;
                }
                if (p.exitValue() == 0) {
                    LogManager.debug("Healthcheck ping OK for port " + config.getPort() + " (via mysqladmin)");
                    return true;
                }
            } catch (Exception ignored) {
            } finally {
                if (myCnf != null) {
                    try {
                        Files.deleteIfExists(myCnf);
                    } catch (IOException ignored) {
                    }
                }
            }
        }
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, config.getPort()), 3000);
            socket.setSoTimeout(3000);
            InputStream in = socket.getInputStream();
            int firstByte = in.read();
            boolean alive = firstByte != -1;
            if (alive) {
                LogManager.debug("Healthcheck socket greeting OK for port " + config.getPort());
            }
            return alive;
        } catch (IOException e) {
            return false;
        }
    }

    private boolean isDatabaseAlive(String name, DatabaseConfig config) {
        if (!isRunning(name)) {
            return false;
        }
        if (checkDatabaseResponsiveOnce(name, config, null)) {
            return true;
        }
        try {
            Thread.sleep(1500);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
        if (!isRunning(name)) {
            return false;
        }
        return checkDatabaseResponsiveOnce(name, config, null);
    }

    private void startWatchdog() {
        watchdogExecutor.scheduleAtFixedRate(() -> {
            if (stopping) {
                return;
            }
            for (Map.Entry<String, DatabaseConfig> entry : activeConfigs.entrySet()) {
                if (stopping) {
                    return;
                }
                String name = entry.getKey();
                DatabaseConfig config = entry.getValue();
                Process observedProc = activeProcesses.get(name);
                Long observedPgPid = activePgPids.get(name);
                if (observedProc == null && observedPgPid == null) {
                    continue;
                }
                LogManager.debug("Watchdog checking database '" + name + "' on port " + config.getPort() + "...");
                if (!isDatabaseAlive(name, config)) {
                    Object dbLock = dbLocks.computeIfAbsent(name, k -> new Object());
                    synchronized (dbLock) {
                        if (stopping || !activeConfigs.containsKey(name)
                                || activeProcesses.get(name) != observedProc
                                || !Objects.equals(activePgPids.get(name), observedPgPid)) {
                            continue;
                        }
                        System.err.println("\n[WATCHDOG] WARNING: Database '" + name + "' on port " + config.getPort()
                                + " has crashed or hung!");
                        System.err.println("[WATCHDOG] Attempting to restart database '" + name + "'...");
                        stopDatabase(name);
                        boolean success = startDatabase(name, config);
                        if (success) {
                            System.out
                                    .println("[WATCHDOG] SUCCESS: Database '" + name + "' was successfully recovered!");
                        } else {
                            System.err.println("[WATCHDOG] ERROR: FAILED to recover database '" + name
                                    + "'. It will remain disabled.");
                        }
                    }
                }
            }
        }, 30, 30, TimeUnit.SECONDS);
    }

    public List<String> getRunningNames() {
        Set<String> candidates = new LinkedHashSet<>(activeProcesses.keySet());
        candidates.addAll(activePgPids.keySet());
        List<String> out = new ArrayList<>();
        for (String name : candidates) {
            if (isRunning(name)) {
                out.add(name);
            }
        }
        return out;
    }

    public boolean isRunning(String name) {
        Process p = activeProcesses.get(name);
        if (p != null) {
            return p.isAlive();
        }
        return PostgresEngine.isPidAlive(activePgPids.get(name));
    }

    public File getBinariesDir() {
        return binariesDir.getAbsoluteFile();
    }

    private void recoverMisplacedDataDirIfNeeded(File dataDir) {
        File mysqlSysDir = new File(dataDir, "mysql");
        if (mysqlSysDir.isDirectory() && mysqlSysDir.list() != null && mysqlSysDir.list().length > 0) {
            return;
        }
        File misplacedDir = new File(binariesDir, "\"" + dataDir.getAbsolutePath() + "\"");
        File misplacedMysqlDir = new File(misplacedDir, "mysql");
        if (misplacedMysqlDir.isDirectory()) {
            System.out.println("[DatabaseManager] Recovering misplaced database directory from '"
                    + misplacedDir.getAbsolutePath() + "' to '" + dataDir.getAbsolutePath() + "'...");
            try {
                dataDir.mkdirs();
                try (var stream = Files.walk(misplacedDir.toPath())) {
                    stream.forEach(src -> {
                        try {
                            Path dest = dataDir.toPath().resolve(misplacedDir.toPath().relativize(src));
                            if (Files.isDirectory(src)) {
                                Files.createDirectories(dest);
                            } else {
                                Files.copy(src, dest, StandardCopyOption.REPLACE_EXISTING);
                            }
                        } catch (IOException ioEx) {
                            System.err.println("[DatabaseManager] Warning: failed to copy recovered file '"
                                    + src + "': " + ioEx.getMessage());
                        }
                    });
                }
            } catch (Exception e) {
                System.err.println("[DatabaseManager] Warning: failed to recover misplaced data dir: " + e.getMessage());
            }
        }
    }

    private static void cleanPartialInitDir(Path dataDir) throws IOException {
        if (!Files.isDirectory(dataDir)) {
            return;
        }
        try (var stream = Files.walk(dataDir)) {
            stream.sorted(java.util.Comparator.reverseOrder())
                    .filter(p -> !p.equals(dataDir))
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                        }
                    });
        }
    }

    private static boolean isDataDirInitialized(File dataDir) {
        File mysqlSysDir = new File(dataDir, "mysql");
        String[] list = mysqlSysDir.isDirectory() ? mysqlSysDir.list() : null;
        return list != null && list.length > 0;
    }

    private void initializeDataDirIfNeeded(File dataDir) throws Exception {
        recoverMisplacedDataDirIfNeeded(dataDir);
        Path dataPath = dataDir.toPath().toAbsolutePath().normalize();
        Path parentDir = dataPath.getParent() != null ? dataPath.getParent() : Path.of(".").toAbsolutePath().normalize();
        Files.createDirectories(parentDir);
        Path legacyMarker = dataPath.resolve(INIT_MARKER_NAME);
        Path siblingMarker = parentDir.resolve(INIT_MARKER_NAME + "_" + dataDir.getName());
        if (Files.exists(legacyMarker) || Files.exists(siblingMarker)) {
            System.out.println("[DatabaseManager] Detected incomplete initialization for '" + dataDir.getName()
                    + "' from an unexpected interruption. Cleaning up and re-initializing...");
            cleanPartialInitDir(dataPath);
            Files.deleteIfExists(siblingMarker);
        }

        if (isDataDirInitialized(dataDir)) {
            LogManager.debug("Data directory '" + dataDir.getPath() + "' is already initialized.");
            return;
        }

        LogManager.debug("Initializing new MariaDB data directory at: " + dataDir.getAbsolutePath());
        if (Files.isDirectory(dataPath)) {
            cleanPartialInitDir(dataPath);
        }
        if (BinaryManager.isWindows()) {
            Files.deleteIfExists(dataPath);
        } else {
            dataDir.mkdirs();
            SecurityUtils.secureDirectory(dataPath);
        }
        Files.writeString(siblingMarker, "initializing\n", StandardCharsets.UTF_8);
        SecurityUtils.secureFile(siblingMarker);

        runDbInstaller(dataDir);
        if (isDataDirInitialized(dataDir)) {
            SecurityUtils.secureDirectory(dataPath);
            Files.deleteIfExists(siblingMarker);
            Files.deleteIfExists(legacyMarker);
        }
    }

    private static String runCapturedInstaller(ProcessBuilder pb, int timeoutSeconds)
            throws IOException, InterruptedException {
        pb.redirectErrorStream(true);
        Process p = pb.start();
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        Thread drain = new Thread(() -> {
            byte[] buf = new byte[4096];
            try (InputStream is = p.getInputStream()) {
                int r;
                while ((r = is.read(buf)) != -1) {
                    if (captured.size() < 32768) {
                        captured.write(buf, 0, Math.min(r, 32768 - captured.size()));
                    }
                }
            } catch (IOException ignored) {
            }
        }, "dbc-installer-drain");
        drain.setDaemon(true);
        drain.start();
        boolean finished = p.waitFor(timeoutSeconds, TimeUnit.SECONDS);
        if (!finished) {
            p.destroyForcibly();
            drain.join(1000);
            return "timed out after " + timeoutSeconds + "s";
        }
        drain.join(2000);
        if (p.exitValue() == 0) {
            return null;
        }
        String details = captured.toString(StandardCharsets.UTF_8).trim();
        return details.isEmpty() ? ("exit code " + p.exitValue()) : details;
    }

    private void runDbInstaller(File dataDir) throws Exception {
        String ext = BinaryManager.isWindows() ? ".exe" : "";
        File binDir = new File(binariesDir, "bin");
        String lastError = "";

        if (BinaryManager.isWindows()) {
            for (String exeName : new String[] { "mysql_install_db.exe", "mariadb-install-db.exe" }) {
                File installer = new File(binDir, exeName);
                if (installer.exists()) {
                    ProcessBuilder pb = new ProcessBuilder(
                            installer.getAbsolutePath(),
                            "--datadir=" + dataDir.getCanonicalPath());
                    pb.directory(binariesDir.getAbsoluteFile());
                    BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                    String err = runCapturedInstaller(pb, 120);
                    if (err == null && isDataDirInitialized(dataDir)) {
                        return;
                    }
                    lastError = err != null ? err : "data directory remained incomplete";
                    cleanPartialInitDir(dataDir.toPath());
                    Files.deleteIfExists(dataDir.toPath());
                    throw new RuntimeException("Windows DB installer failed: " + lastError);
                }
            }
        }

        String[] relCandidates = {
                "./scripts/mariadb-install-db" + ext,
                "./bin/mariadb-install-db" + ext,
                "./scripts/mysql_install_db" + ext,
                "./bin/mysql_install_db" + ext
        };
        for (String relCandidate : relCandidates) {
            File candidate = new File(binariesDir, relCandidate.substring(2));
            if (candidate.exists()) {
                LogManager.debug("Running POSIX DB installer: " + candidate.getAbsolutePath());
                ProcessBuilder pb = new ProcessBuilder(
                        relCandidate,
                        "--no-defaults",
                        "--force",
                        "--skip-name-resolve",
                        "--auth-root-authentication-method=normal",
                        "--datadir=" + dataDir.getAbsolutePath(),
                        "--basedir=.");
                pb.directory(binariesDir.getAbsoluteFile());
                BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                String err = runCapturedInstaller(pb, 120);
                if (err == null && isDataDirInitialized(dataDir)) {
                    LogManager.debug("POSIX DB initialization completed successfully.");
                    return;
                }
                lastError = err != null ? err : "data directory remained incomplete";
                LogManager.debug("DB installer candidate '" + relCandidate + "' failed: " + lastError);
                cleanPartialInitDir(dataDir.toPath());
            }
        }

        File mysqld = new File(binDir, "mariadbd" + ext);
        if (!mysqld.exists()) {
            mysqld = new File(binDir, "mysqld" + ext);
        }
        LogManager.debug("Running fallback initialization via: " + mysqld.getAbsolutePath() + " --initialize-insecure");
        ProcessBuilder pb = new ProcessBuilder(
                mysqld.getAbsolutePath(),
                "--no-defaults",
                "--initialize-insecure",
                "--datadir=" + dataDir.getAbsolutePath(),
                "--basedir=" + binariesDir.getAbsolutePath());
        pb.directory(binariesDir.getAbsoluteFile());
        BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
        String err = runCapturedInstaller(pb, 120);
        if (err != null || !isDataDirInitialized(dataDir)) {
            cleanPartialInitDir(dataDir.toPath());
            String reason = err != null ? err : (lastError.isEmpty() ? "unknown error" : lastError);
            throw new RuntimeException("Database initialization failed for " + dataDir.getName() + ": " + reason);
        }
    }

    private void executeSqlSecurely(String dbName, DatabaseConfig config, String sql, String adminUser,
            char[] password, Path overrideCaPath) throws Exception {
        String osExt = BinaryManager.isWindows() ? ".exe" : "";
        File mysqlExe = new File(new File(binariesDir, "bin"), "mariadb" + osExt);
        if (!mysqlExe.exists()) {
            mysqlExe = new File(new File(binariesDir, "bin"), "mysql" + osExt);
        }
        if (!mysqlExe.exists()) {
            throw new IllegalStateException("Could not find mariadb/mysql client binary in " + binariesDir);
        }
        ClientTarget target = resolveInternalClientTarget(dbName, config, overrideCaPath);
        Path myCnf = SecurityUtils.createSecureTempFile("dbc_sql_", ".cnf");
        try {
            SecurityUtils.writeMyCnf(myCnf, password, target.sslCa(), target.verifyServerCert());
            List<String> cmd = new ArrayList<>();
            cmd.add(mysqlExe.getAbsolutePath());
            cmd.add("--defaults-file=" + myCnf.toAbsolutePath());
            cmd.addAll(target.transportArgs());
            cmd.add("-u");
            cmd.add(adminUser);
            cmd.add("-e");
            cmd.add(sql);

            ProcessBuilder pb = new ProcessBuilder(cmd);
            BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
            Process p = pb.start();
            boolean finished = p.waitFor(15, TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                throw new RuntimeException("SQL execution timed out");
            }
            if (p.exitValue() != 0) {
                throw new RuntimeException("SQL client exited with code " + p.exitValue());
            }
        } finally {
            Files.deleteIfExists(myCnf);
        }
    }

    public static boolean isLoopbackBindAddress(String cleanBindIp) {
        if (cleanBindIp == null || cleanBindIp.isBlank()) {
            return true;
        }
        String lower = cleanBindIp.trim().toLowerCase(Locale.ROOT);
        return lower.equals("localhost") || lower.equals("127.0.0.1") || lower.equals("::1")
                || lower.startsWith("127.");
    }

    public static List<String> parseAllowedHosts(String allowedHosts) {
        List<String> hosts = new ArrayList<>();
        if (allowedHosts == null || allowedHosts.isBlank()) {
            return hosts;
        }
        for (String raw : allowedHosts.split(",")) {
            String host = raw.trim();
            if (host.isEmpty()) {
                continue;
            }
            if (host.startsWith("[") && host.endsWith("]") && host.length() > 2) {
                host = host.substring(1, host.length() - 1).trim();
            }
            if (host.length() > 255 || !host.matches("^[a-zA-Z0-9.:_%/-]+$")) {
                throw new IllegalArgumentException(
                        "Invalid allowed-hosts entry '" + raw.trim()
                                + "'. Allowed characters: letters, digits, '.', ':', '_', '%', '/', '-'.");
            }
            if (!hosts.contains(host)) {
                hosts.add(host);
            }
        }
        return hosts;
    }

    static void writeBootstrapSql(Appendable out, String dbName, String safeUser, char[] password, String cleanBindIp)
            throws IOException {
        writeBootstrapSql(out, dbName, safeUser, password, cleanBindIp, false, true, false, "");
    }

    static void writeBootstrapSql(Appendable out, String dbName, String safeUser, char[] password, String cleanBindIp,
            boolean ssl, boolean requireSecureTransport, boolean requireX509) throws IOException {
        writeBootstrapSql(out, dbName, safeUser, password, cleanBindIp, ssl, requireSecureTransport, requireX509, "");
    }

    static void writeBootstrapSql(Appendable out, String dbName, String safeUser, char[] password, String cleanBindIp,
            boolean ssl, boolean requireSecureTransport, boolean requireX509, String allowedHosts) throws IOException {
        writeBootstrapSql(out, dbName, safeUser, password, cleanBindIp, ssl, requireSecureTransport, requireX509,
                allowedHosts, "");
    }

    static void writeBootstrapSql(Appendable out, String dbName, String safeUser, char[] password, String cleanBindIp,
            boolean ssl, boolean requireSecureTransport, boolean requireX509, String allowedHosts, String previousUser)
            throws IOException {
        char[] safePassword = (password != null) ? password : new char[0];
        String sysUser = System.getProperty("user.name", "root");
        String localHostname = "";
        try {
            localHostname = InetAddress.getLocalHost().getHostName();
        } catch (Exception ignored) {
        }

        List<String> configuredAllowed = parseAllowedHosts(allowedHosts);
        List<String> remoteGrantHosts;
        if (!configuredAllowed.isEmpty()) {
            remoteGrantHosts = configuredAllowed;
        } else if (!isLoopbackBindAddress(cleanBindIp)) {
            remoteGrantHosts = List.of("%");
        } else {
            remoteGrantHosts = List.of();
        }

        // First statement must flush privileges to exit --bootstrap skip-grant-tables mode.
        out.append("FLUSH PRIVILEGES;\n");
        out.append("CREATE DATABASE IF NOT EXISTS `");
        out.append(dbName);
        out.append("`;\n");

        out.append("DROP USER IF EXISTS ''@'localhost';\n");
        out.append("DROP USER IF EXISTS ''@'%';\n");
        if (!localHostname.isBlank()) {
            out.append("DROP USER IF EXISTS ''@'");
            SecurityUtils.appendSqlEscaped(out, localHostname.toCharArray());
            out.append("';\n");
        }
        out.append("DELETE FROM mysql.global_priv WHERE User='';\n");
        out.append("DELETE FROM mysql.db WHERE User='';\n");
        if (!localHostname.isBlank()
                && !localHostname.equals("localhost")
                && !localHostname.equals("127.0.0.1")
                && !localHostname.equals("::1")) {
            out.append("DROP USER IF EXISTS 'root'@'");
            SecurityUtils.appendSqlEscaped(out, localHostname.toCharArray());
            out.append("';\n");
        }
        out.append("DELETE FROM mysql.global_priv WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');\n");
        out.append("DELETE FROM mysql.db WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');\n");
        if (!sysUser.equalsIgnoreCase("root") && !sysUser.equalsIgnoreCase(safeUser)) {
            out.append("DROP USER IF EXISTS '");
            SecurityUtils.appendSqlEscaped(out, sysUser.toCharArray());
            out.append("'@'localhost';\n");
            out.append("DELETE FROM mysql.global_priv WHERE User='");
            SecurityUtils.appendSqlEscaped(out, sysUser.toCharArray());
            out.append("';\n");
            out.append("DELETE FROM mysql.db WHERE User='");
            SecurityUtils.appendSqlEscaped(out, sysUser.toCharArray());
            out.append("';\n");
        }
        if (previousUser != null
                && previousUser.matches("^[a-zA-Z0-9_]{1,80}$")
                && !previousUser.equalsIgnoreCase("root")
                && !previousUser.equalsIgnoreCase(safeUser)) {
            out.append("DELETE FROM mysql.global_priv WHERE User='");
            SecurityUtils.appendSqlEscaped(out, previousUser.toCharArray());
            out.append("';\n");
            out.append("DELETE FROM mysql.db WHERE User='");
            SecurityUtils.appendSqlEscaped(out, previousUser.toCharArray());
            out.append("';\n");
        }
        out.append("FLUSH PRIVILEGES;\n");

        Set<String> rootAdminHosts = new LinkedHashSet<>();
        rootAdminHosts.add("localhost");
        rootAdminHosts.add("127.0.0.1");
        rootAdminHosts.add("::1");
        if (!cleanBindIp.equals("0.0.0.0") && !cleanBindIp.equals("%") && !cleanBindIp.equals("::")) {
            rootAdminHosts.add(cleanBindIp);
        }
        for (String h : rootAdminHosts) {
            writeUserCredentials(out, "root", h, safePassword, "REQUIRE NONE");
            out.append("GRANT ALL PRIVILEGES ON *.* TO 'root'@'");
            SecurityUtils.appendSqlEscaped(out, h.toCharArray());
            out.append("' WITH GRANT OPTION;\n");
        }

        if (safeUser.equalsIgnoreCase("root")) {
            String remoteRootReq = (ssl && requireSecureTransport) ? "REQUIRE SSL" : "REQUIRE NONE";
            for (String h : remoteGrantHosts) {
                if (rootAdminHosts.contains(h)) {
                    continue;
                }
                writeUserCredentials(out, "root", h, safePassword, remoteRootReq);
                out.append("GRANT ALL PRIVILEGES ON `");
                out.append(dbName);
                out.append("`.* TO 'root'@'");
                SecurityUtils.appendSqlEscaped(out, h.toCharArray());
                out.append("';\n");
            }
        } else {
            String appReqClause;
            if (ssl && requireX509) {
                appReqClause = "REQUIRE X509";
            } else if (ssl && requireSecureTransport) {
                appReqClause = "REQUIRE SSL";
            } else {
                appReqClause = "REQUIRE NONE";
            }
            Set<String> appHosts = new LinkedHashSet<>(remoteGrantHosts);
            appHosts.add("127.0.0.1");
            appHosts.add("localhost");
            appHosts.add("::1");

            // Revoke stale hosts for safeUser when allowed-hosts is narrowed or switched back to loopback
            StringBuilder hostInClause = new StringBuilder();
            boolean firstHost = true;
            for (String h : appHosts) {
                if (!firstHost) {
                    hostInClause.append(", ");
                }
                firstHost = false;
                hostInClause.append("'");
                SecurityUtils.appendSqlEscaped(hostInClause, h.toCharArray());
                hostInClause.append("'");
            }
            out.append("DELETE FROM mysql.global_priv WHERE User='");
            SecurityUtils.appendSqlEscaped(out, safeUser.toCharArray());
            out.append("' AND Host NOT IN (");
            out.append(hostInClause);
            out.append(");\n");
            out.append("DELETE FROM mysql.db WHERE User='");
            SecurityUtils.appendSqlEscaped(out, safeUser.toCharArray());
            out.append("' AND Host NOT IN (");
            out.append(hostInClause);
            out.append(");\n");
            out.append("FLUSH PRIVILEGES;\n");

            for (String h : appHosts) {
                writeUserCredentials(out, safeUser, h, safePassword, appReqClause);
                out.append("GRANT ALL PRIVILEGES ON `");
                out.append(dbName);
                out.append("`.* TO '");
                out.append(safeUser);
                out.append("'@'");
                SecurityUtils.appendSqlEscaped(out, h.toCharArray());
                out.append("';\n");
            }
        }
        out.append("FLUSH PRIVILEGES;\n");
    }

    private void applyBootstrapSql(
            File dataDir, File mysqld, String dbName, String safeUser, char[] password, String cleanBindIp,
            boolean ssl, boolean requireSecureTransport, boolean requireX509, String allowedHosts)
            throws IOException, InterruptedException {
        List<String> cmd = List.of(
                mysqld.getAbsolutePath(),
                "--no-defaults",
                "--basedir=" + binariesDir.getAbsolutePath(),
                "--datadir=" + dataDir.getAbsolutePath(),
                "--bootstrap");
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.directory(binariesDir.getAbsoluteFile());
        LogManager.configureProcessTimezone(pb.environment());
        BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
        pb.redirectErrorStream(true);
        Process proc = pb.start();

        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        Thread drainThread = new Thread(() -> {
            byte[] buf = new byte[4096];
            try (InputStream is = proc.getInputStream()) {
                int read;
                while ((read = is.read(buf)) != -1) {
                    if (captured.size() < 65536) {
                        captured.write(buf, 0, Math.min(read, 65536 - captured.size()));
                    }
                }
            } catch (IOException ignored) {
            }
        }, "dbc-bootstrap-drain");
        drainThread.setDaemon(true);
        drainThread.start();

        Path markerPath = dataDir.toPath().resolve(MANAGED_USER_MARKER_NAME);
        String prevUser = "";
        if (!Files.isSymbolicLink(markerPath)
                && Files.isRegularFile(markerPath, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            try {
                String rawPrev = Files.readString(markerPath, StandardCharsets.UTF_8).trim();
                if (rawPrev.matches("^[a-zA-Z0-9_]{1,80}$")) {
                    prevUser = rawPrev;
                }
            } catch (IOException ignored) {
                prevUser = "";
            }
        }
        final String effectivePrevUser = prevUser;

        try (BufferedWriter w = new BufferedWriter(
                new OutputStreamWriter(proc.getOutputStream(), StandardCharsets.UTF_8))) {
            writeBootstrapSql(w, dbName, safeUser, password, cleanBindIp, ssl, requireSecureTransport, requireX509,
                    allowedHosts, effectivePrevUser);
        }

        boolean finished = proc.waitFor(30, TimeUnit.SECONDS);
        if (!finished) {
            proc.destroyForcibly();
            drainThread.join(1000);
            throw new RuntimeException("MariaDB bootstrap timed out for database " + dbName);
        }
        drainThread.join(2000);

        if (proc.exitValue() != 0) {
            String details = captured.toString(StandardCharsets.UTF_8).trim();
            throw new RuntimeException(
                    "MariaDB bootstrap failed (exit " + proc.exitValue() + ") for " + dbName
                            + (details.isEmpty() ? "" : ": " + details));
        }

        if (Files.isSymbolicLink(markerPath)) {
            throw new SecurityException("Refusing to write symlinked managed-user marker: " + markerPath);
        }
        if (markerPath.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            java.util.Set<java.nio.file.attribute.PosixFilePermission> perms = java.util.EnumSet.of(
                    java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                    java.nio.file.attribute.PosixFilePermission.OWNER_WRITE);
            Files.deleteIfExists(markerPath);
            try (java.io.OutputStream out = Files.newOutputStream(markerPath,
                    java.nio.file.StandardOpenOption.CREATE_NEW, java.nio.file.StandardOpenOption.WRITE)) {
                out.write((safeUser + "\n").getBytes(StandardCharsets.UTF_8));
            }
            Files.setPosixFilePermissions(markerPath, perms);
        } else {
            Files.writeString(markerPath, safeUser + "\n", StandardCharsets.UTF_8);
        }
        SecurityUtils.secureFile(markerPath);
    }

    private static void writeUserCredentials(Appendable out, String user, String host, char[] password,
            String requireClause) throws IOException {
        out.append("CREATE USER IF NOT EXISTS '");
        out.append(user);
        out.append("'@'");
        SecurityUtils.appendSqlEscaped(out, host.toCharArray());
        out.append("' IDENTIFIED BY '");
        SecurityUtils.appendSqlEscaped(out, password);
        out.append("' ");
        out.append(requireClause);
        out.append(";\n");

        out.append("ALTER USER IF EXISTS '");
        out.append(user);
        out.append("'@'");
        SecurityUtils.appendSqlEscaped(out, host.toCharArray());
        out.append("' IDENTIFIED BY '");
        SecurityUtils.appendSqlEscaped(out, password);
        out.append("' ");
        out.append(requireClause);
        out.append(";\n");
    }

    private File prepareErrorLogFile(File dataDir) {
        return prepareErrorLogFile(dataDir, "mariadb_error.log");
    }

    private File prepareErrorLogFile(File dataDir, String filename) {
        File errLogFile = new File(dataDir, filename);
        try {
            if (errLogFile.exists() && errLogFile.length() > MAX_ERROR_LOG_BYTES) {
                File oldLog = new File(dataDir, filename + ".old");
                Files.move(errLogFile.toPath(), oldLog.toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
            if (!errLogFile.exists()) {
                errLogFile.createNewFile();
            }
            SecurityUtils.secureFile(errLogFile.toPath());
        } catch (Exception ignored) {
        }
        return errLogFile;
    }

    private String readTailFromOffset(File logFile, long offset) {
        if (!logFile.exists()) {
            return "";
        }
        try (RandomAccessFile raf = new RandomAccessFile(logFile, "r")) {
            long len = raf.length();
            if (len <= offset) {
                return "";
            }
            long start = Math.max(offset, len - 8192L);
            raf.seek(start);
            byte[] buf = new byte[(int) (len - start)];
            raf.readFully(buf);
            String chunk = new String(buf, StandardCharsets.UTF_8).trim();
            if (chunk.isEmpty()) {
                return "";
            }
            String[] lines = chunk.split("\\R");
            int from = Math.max(0, lines.length - 8);
            StringBuilder sb = new StringBuilder("\n");
            for (int i = from; i < lines.length; i++) {
                if (i > from) {
                    sb.append('\n');
                }
                sb.append(lines[i]);
            }
            return sb.toString();
        } catch (Exception ignored) {
            return "";
        }
    }

    public boolean startDatabase(String name, DatabaseConfig config) {
        Object dbLock = dbLocks.computeIfAbsent(name, k -> new Object());
        synchronized (dbLock) {
            if (stopping) {
                return false;
            }
            if (isRunning(name)) {
                System.out.println("Database " + name + " is already running.");
                return true;
            }
            activeProcesses.remove(name);
            activePgPids.remove(name);
            activeConfigs.remove(name);

            if (config == null) {
                System.err.println("Database configuration for '" + name + "' is missing.");
                return false;
            }
            if (!name.matches("^[a-zA-Z0-9_-]{1,64}$")) {
                System.err.println("Invalid database name: '" + name
                        + "'. Only 1-64 alphanumeric characters, hyphens, and underscores are allowed.");
                return false;
            }
            if (config.getPort() <= 0 || config.getPort() > 65535) {
                System.err.println("Invalid port for database '" + name + "': " + config.getPort());
                return false;
            }
            boolean isRedis = config.isRedisFamily();
            boolean isPg = config.isPostgres();
            String safeUser = (config.getUsername() == null || config.getUsername().isEmpty())
                    ? (isRedis ? "default" : (isPg ? "postgres" : "root"))
                    : config.getUsername();
            int maxUserLen = isPg ? 63 : 80;
            String userRegex = isRedis ? "^[a-zA-Z0-9_.-]{1,80}$" : ("^[a-zA-Z0-9_]{1," + maxUserLen + "}$");
            if (!safeUser.matches(userRegex)) {
                System.err.println("Invalid username for database '" + name
                        + (isRedis
                                ? "': must be 1-80 alphanumeric characters, '_', '.', or '-'."
                                : (isPg
                                        ? "': must be 1-63 alphanumeric characters and underscores."
                                        : "': must be 1-80 alphanumeric characters and underscores.")));
                return false;
            }
            if (isPg && safeUser.toLowerCase(Locale.ROOT).startsWith("pg_")) {
                System.err.println("Invalid username for PostgreSQL database '" + name
                        + "': role names starting with 'pg_' are reserved.");
                return false;
            }

            boolean portReserved = false;
            synchronized (portCheckLock) {
                for (Map.Entry<String, DatabaseConfig> entry : activeConfigs.entrySet()) {
                    if (!entry.getKey().equals(name) && entry.getValue().getPort() == config.getPort()) {
                        System.err.println("Failed to start database " + name + ": Port " + config.getPort()
                                + " is already in use by active database '" + entry.getKey() + "'.");
                        return false;
                    }
                }
                String startingOwner = startingPorts.get(config.getPort());
                if (startingOwner != null && !startingOwner.equals(name)) {
                    System.err.println("Failed to start database " + name + ": Port " + config.getPort()
                            + " is already being claimed by '" + startingOwner + "'.");
                    return false;
                }
                startingPorts.put(config.getPort(), name);
                portReserved = true;
            }

            try {
                System.out.println("Starting " + config.displayEngine() + " database: " + name
                        + " on port " + config.getPort() + "...");

                String cleanBindIp = normalizeBindAddress(config.getIp());
                if (!cleanBindIp.matches("^[a-zA-Z0-9.:_-]+$") && !cleanBindIp.equals("%")) {
                    throw new IllegalArgumentException("Invalid IP address or hostname in config.");
                }
                String connectHost = resolveConnectHost(cleanBindIp);

                File dataDir = new File(databasesDir, name);
                if (isRedis) {
                    if (new File(dataDir, "mysql").isDirectory()) {
                        System.err.println("Failed to start database " + name + ": directory '"
                                + dataDir.getPath() + "' contains MariaDB data ('mysql/'). "
                                + "Refusing to start as Redis/Valkey.");
                        return false;
                    }
                    if (new File(dataDir, "PG_VERSION").isFile()) {
                        System.err.println("Failed to start database " + name + ": directory '"
                                + dataDir.getPath() + "' contains PostgreSQL data ('PG_VERSION'). "
                                + "Refusing to start as Redis/Valkey.");
                        return false;
                    }
                } else if (isPg) {
                    if (new File(dataDir, "mysql").isDirectory()) {
                        System.err.println("Failed to start database " + name + ": directory '"
                                + dataDir.getPath() + "' contains MariaDB data ('mysql/'). "
                                + "Refusing to start as PostgreSQL.");
                        return false;
                    }
                    if (new File(dataDir, "redis.conf").exists() || new File(dataDir, "dump.rdb").exists()) {
                        System.err.println("Failed to start database " + name + ": directory '"
                                + dataDir.getPath() + "' contains Redis/Valkey data ('redis.conf'/'dump.rdb'). "
                                + "Refusing to start as PostgreSQL.");
                        return false;
                    }
                } else {
                    if (new File(dataDir, "redis.conf").exists() || new File(dataDir, "dump.rdb").exists()) {
                        System.err.println("Failed to start database " + name + ": directory '"
                                + dataDir.getPath() + "' contains Redis/Valkey data ('redis.conf'/'dump.rdb'). "
                                + "Refusing to start as MariaDB.");
                        return false;
                    }
                    if (new File(dataDir, "PG_VERSION").isFile()) {
                        System.err.println("Failed to start database " + name + ": directory '"
                                + dataDir.getPath() + "' contains PostgreSQL data ('PG_VERSION'). "
                                + "Refusing to start as MariaDB.");
                        return false;
                    }
                }

                if (isPortOpen(connectHost, config.getPort(), 500)) {
                    System.err.println("Failed to start database " + name + ": Port " + config.getPort()
                            + " is already in use on " + connectHost + ".");
                    return false;
                }

                if (isRedis) {
                    return startRedisDatabase(name, config, dataDir);
                }
                if (isPg) {
                    return startPostgresDatabase(name, config, dataDir, safeUser);
                }

                synchronized (portCheckLock) {
                    boolean hasActiveMariaDb = activeConfigs.entrySet().stream().anyMatch(e -> {
                        Process p = activeProcesses.get(e.getKey());
                        return p != null && p.isAlive() && e.getValue().isMariaDb();
                    });
                    if (!hasActiveMariaDb) {
                        if (!BinaryManager.ensureBinaries(binariesDir)) {
                            return false;
                        }
                    }
                    BinaryManager.ensureExecutablePermissions(binariesDir);
                }

                initializeDataDirIfNeeded(dataDir);

                TlsManager.TlsBundle tlsBundle = null;
                List<String> tlsFingerprints = null;
                if (config.isSsl()) {
                    if (config.isRequireX509() && safeUser.equalsIgnoreCase("root")) {
                        System.out.println("[WARNING] Database '" + name
                                + "' has require-x509 = true with username 'root'. "
                                + "DBC keeps local root usable without X509 for internal operations; "
                                + "use a dedicated non-root username for strict mTLS enforcement.");
                    }
                    tlsBundle = tlsManager.ensureDatabaseTls(name, config);
                    tlsFingerprints = readTlsFingerprints(List.of(
                            tlsBundle.caPath(), tlsBundle.serverCertPath(), tlsBundle.serverKeyPath()));
                }

                String ext = BinaryManager.isWindows() ? ".exe" : "";
                File binDir = new File(binariesDir, "bin");
                File mysqld = new File(binDir, "mariadbd" + ext);
                if (!mysqld.exists()) {
                    mysqld = new File(binDir, "mysqld" + ext);
                }
                if (!mysqld.exists()) {
                    throw new IllegalStateException("Could not find mariadbd or mysqld in " + binDir.getAbsolutePath());
                }

                applyBootstrapSql(dataDir, mysqld, name, safeUser, config.getPassword(), cleanBindIp,
                        config.isSsl(), config.isRequireSecureTransport(), config.isRequireX509(),
                        config.getAllowedHosts());

                File pidFile = new File(dataDir, "mysql.pid");
                File errLogFile = prepareErrorLogFile(dataDir);
                long logOffset = errLogFile.exists() ? errLogFile.length() : 0L;

                List<String> cmd = new ArrayList<>();
                cmd.add(mysqld.getAbsolutePath());
                cmd.add("--no-defaults");
                cmd.add("--basedir=" + binariesDir.getAbsolutePath());
                cmd.add("--datadir=" + dataDir.getAbsolutePath());
                cmd.add("--port=" + config.getPort());
                cmd.add("--pid-file=" + pidFile.getAbsolutePath());
                cmd.add("--max_allowed_packet=64M");
                cmd.add("--max-connect-errors=1000000");
                cmd.add("--console");

                if (tlsBundle != null) {
                    cmd.add("--ssl-ca=" + tlsBundle.caPath().toAbsolutePath());
                    cmd.add("--ssl-cert=" + tlsBundle.serverCertPath().toAbsolutePath());
                    cmd.add("--ssl-key=" + tlsBundle.serverKeyPath().toAbsolutePath());
                    cmd.add("--tls_version=" + tlsBundle.tlsVersion());
                    if (config.isRequireSecureTransport()) {
                        cmd.add("--require_secure_transport=ON");
                    }
                }

                String tzArg = LogManager.getMariadbTimezoneArg();
                if (tzArg != null) {
                    cmd.add(tzArg);
                }

                Path socketPath = null;
                if (!BinaryManager.isWindows()) {
                    socketPath = SecurityUtils.resolveUnixSocketPath(config.getPort(), name);
                    try {
                        Files.deleteIfExists(socketPath);
                    } catch (IOException ignored) {
                    }
                    cmd.add("--socket=" + socketPath.toAbsolutePath());
                }
                if (!cleanBindIp.equals("%")) {
                    cmd.add("--bind-address=" + cleanBindIp);
                }

                LogManager.debug("Launching MariaDB daemon for '" + name + "' at " + dataDir.getAbsolutePath());
                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.directory(binariesDir.getAbsoluteFile());
                LogManager.configureProcessTimezone(pb.environment());
                BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                pb.redirectOutput(ProcessBuilder.Redirect.appendTo(errLogFile));
                pb.redirectErrorStream(true);
                Process proc = pb.start();

                Path startedCaPath = tlsBundle != null ? tlsBundle.caPath() : null;
                boolean started = false;
                boolean abortedForShutdown = false;
                for (int i = 0; i < 60; i++) {
                    if (stopping || Thread.currentThread().isInterrupted()) {
                        abortedForShutdown = true;
                        break;
                    }
                    if (!proc.isAlive()) {
                        break;
                    }
                    if (checkDatabaseResponsiveOnce(name, config, startedCaPath) && proc.isAlive()) {
                        started = true;
                        break;
                    }
                    try {
                        Thread.sleep(500);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        abortedForShutdown = true;
                        break;
                    }
                }

                if (!started || abortedForShutdown) {
                    terminateUnregisteredProcess(name, config, proc, socketPath, startedCaPath, null);
                    if (abortedForShutdown) {
                        return false;
                    }
                    String details = readTailFromOffset(errLogFile, logOffset);
                    throw new RuntimeException(
                            "Database process for " + name + " failed to start on port " + config.getPort()
                                    + details);
                }

                synchronized (portCheckLock) {
                    if (stopping || Thread.currentThread().isInterrupted()) {
                        abortedForShutdown = true;
                    } else {
                        activeProcesses.put(name, proc);
                        activeConfigs.put(name, config.copy());
                        if (startedCaPath != null) {
                            activeCaPaths.put(name, startedCaPath);
                        } else {
                            activeCaPaths.remove(name);
                        }
                        activeTlsBundles.remove(name);
                        if (tlsFingerprints != null) {
                            activeTlsFingerprints.put(name, tlsFingerprints);
                        } else {
                            activeTlsFingerprints.remove(name);
                        }
                    }
                }
                if (abortedForShutdown) {
                    terminateUnregisteredProcess(name, config, proc, socketPath, startedCaPath, null);
                    return false;
                }
                System.out.println("Database " + name + " successfully started!");
                return true;
            } catch (Exception e) {
                System.err.println("Failed to start database " + name + ": " + e.getMessage());
                return false;
            } finally {
                if (portReserved) {
                    startingPorts.remove(config.getPort(), name);
                }
            }
        }
    }

    private boolean startRedisDatabase(String name, DatabaseConfig config, File dataDir) throws Exception {
        if (!config.getAllowedHosts().isBlank()) {
            System.out.println("[WARNING] Database '" + name + "' uses " + config.displayEngine()
                    + ", which does not enforce allowed-hosts internally. Restrict access via bind IP and firewall rules.");
        }
        File redisBinDir = getOrResolveRedisBinariesDir();
        if (!RedisEngine.ensureBinaries(redisBinDir, config.isSsl(), config.getEngine())) {
            return false;
        }
        File serverExe = RedisEngine.findServerExe(redisBinDir, config.getEngine());
        if (serverExe == null) {
            throw new IllegalStateException("Could not find redis-server/valkey-server in "
                    + new File(redisBinDir, "bin").getAbsolutePath());
        }
        RedisEngine.ServerCapabilities caps = RedisEngine.detectServerCapabilities(serverExe, redisBinDir);
        if (!caps.ok()) {
            throw new IllegalStateException("Redis/Valkey binary failed --version check: " + serverExe.getPath());
        }
        if (config.isSsl() && !caps.supportsTls()) {
            throw new IllegalStateException("TLS is enabled for '" + name + "', but '" + serverExe.getName()
                    + "' was built without TLS support.");
        }

        if (!dataDir.exists()) {
            dataDir.mkdirs();
        }
        SecurityUtils.secureDirectory(dataDir.toPath());

        TlsManager.TlsBundle tlsBundle = null;
        List<String> tlsFingerprints = null;
        if (config.isSsl()) {
            tlsBundle = tlsManager.ensureDatabaseTls(name, config);
            tlsFingerprints = readTlsFingerprints(List.of(
                    tlsBundle.caPath(), tlsBundle.serverCertPath(), tlsBundle.serverKeyPath()));
        }

        Path socketPath = null;
        if (!BinaryManager.isWindows()) {
            socketPath = SecurityUtils.resolveUnixSocketPath(config.getPort(), name);
            try {
                Files.deleteIfExists(socketPath);
            } catch (IOException ignored) {
            }
        }

        File errLogFile = prepareErrorLogFile(dataDir, "redis_error.log");
        long logOffset = errLogFile.exists() ? errLogFile.length() : 0L;

        Path confPath = dataDir.toPath().resolve("redis.conf");
        RedisEngine.validateAclUsername(config, caps.majorVersion());
        RedisEngine.writeRedisConf(confPath, dataDir.toPath(), config, socketPath, tlsBundle, caps.majorVersion());

        LogManager.debug("Launching " + config.displayEngine() + " daemon for '" + name + "' at "
                + dataDir.getAbsolutePath());
        boolean isWin = BinaryManager.isWindows();
        ProcessBuilder pb = isWin
                ? new ProcessBuilder(serverExe.getAbsolutePath(), confPath.toAbsolutePath().toString())
                : new ProcessBuilder(serverExe.getAbsolutePath(), "-");
        pb.directory(dataDir.getAbsoluteFile());
        LogManager.configureProcessTimezone(pb.environment());
        RedisEngine.configureLibraryEnvironment(pb.environment(), redisBinDir);
        pb.redirectOutput(ProcessBuilder.Redirect.appendTo(errLogFile));
        pb.redirectErrorStream(true);
        Process proc = pb.start();

        if (!isWin) {
            try (BufferedWriter w = new BufferedWriter(
                    new OutputStreamWriter(proc.getOutputStream(), StandardCharsets.UTF_8))) {
                RedisEngine.writeRuntimeRedisConf(w, dataDir.toPath(), config, socketPath, tlsBundle,
                        caps.majorVersion());
            } catch (IOException ignored) {
            }
        }

        Path startedCaPath = tlsBundle != null ? tlsBundle.caPath() : null;
        boolean winAuthApplied = !isWin;
        boolean started = false;
        boolean abortedForShutdown = false;
        for (int i = 0; i < 60; i++) {
            if (stopping || Thread.currentThread().isInterrupted()) {
                abortedForShutdown = true;
                break;
            }
            if (!proc.isAlive()) {
                break;
            }
            if (!winAuthApplied) {
                try {
                    RedisEngine.applyRuntimeAuth(name, config, caps.majorVersion(), tlsBundle, startedCaPath);
                    winAuthApplied = true;
                } catch (IOException connEx) {
                    try {
                        Thread.sleep(500);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        abortedForShutdown = true;
                        break;
                    }
                    continue;
                }
            }
            if (checkDatabaseResponsiveOnce(name, config, startedCaPath, tlsBundle) && proc.isAlive()) {
                started = true;
                break;
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                abortedForShutdown = true;
                break;
            }
        }

        if (!started || abortedForShutdown) {
            terminateUnregisteredProcess(name, config, proc, socketPath, startedCaPath, tlsBundle);
            if (abortedForShutdown) {
                return false;
            }
            String details = readTailFromOffset(errLogFile, logOffset);
            throw new RuntimeException(config.displayEngine() + " process for " + name
                    + " failed to start on port " + config.getPort() + details);
        }

        synchronized (portCheckLock) {
            if (stopping || Thread.currentThread().isInterrupted()) {
                abortedForShutdown = true;
            } else {
                activeProcesses.put(name, proc);
                activeConfigs.put(name, config.copy());
                if (startedCaPath != null) {
                    activeCaPaths.put(name, startedCaPath);
                } else {
                    activeCaPaths.remove(name);
                }
                if (tlsBundle != null) {
                    activeTlsBundles.put(name, tlsBundle);
                } else {
                    activeTlsBundles.remove(name);
                }
                if (tlsFingerprints != null) {
                    activeTlsFingerprints.put(name, tlsFingerprints);
                } else {
                    activeTlsFingerprints.remove(name);
                }
            }
        }
        if (abortedForShutdown) {
            terminateUnregisteredProcess(name, config, proc, socketPath, startedCaPath, tlsBundle);
            return false;
        }
        System.out.println("Database " + name + " (" + config.displayEngine() + ") successfully started!");
        return true;
    }

    private boolean startPostgresDatabase(String name, DatabaseConfig config, File dataDir, String safeUser)
            throws Exception {
        File pgBinDir = getPostgresBinariesDir();
        if (!PostgresEngine.ensureBinaries(pgBinDir)) {
            return false;
        }
        File pgExe = PostgresEngine.findPostgresExe(pgBinDir);
        if (pgExe == null) {
            throw new IllegalStateException("Could not find postgres in "
                    + new File(pgBinDir, "bin").getAbsolutePath());
        }

        PostgresEngine.initializeDataDirIfNeeded(pgBinDir, dataDir);

        TlsManager.TlsBundle tlsBundle = null;
        List<String> tlsFingerprints = null;
        if (config.isSsl()) {
            tlsBundle = tlsManager.ensureDatabaseTls(name, config);
            tlsFingerprints = readTlsFingerprints(List.of(
                    tlsBundle.caPath(), tlsBundle.serverCertPath(), tlsBundle.serverKeyPath()));
        }

        Path startedCaPath = tlsBundle != null ? tlsBundle.caPath() : null;

        if (BinaryManager.isWindows()) {
            // On Windows, postgres.exe rejects Administrator accounts directly, while pg_ctl.exe
            // uses Win32 CreateRestrictedToken to drop admin privileges safely.
            PostgresEngine.writePostgresqlConf(dataDir.toPath().resolve("postgresql.conf"), config, null, tlsBundle);
            PostgresEngine.writeWindowsBootstrapPgHbaConf(dataDir.toPath().resolve("pg_hba.conf"), config);

            File errLogFile = prepareErrorLogFile(dataDir, "postgres_error.log");
            long logOffset = errLogFile.exists() ? errLogFile.length() : 0L;

            LogManager.debug("Launching PostgreSQL via pg_ctl for '" + name + "' at " + dataDir.getAbsolutePath());
            long pgPid = PostgresEngine.startViaPgCtl(pgBinDir, dataDir, errLogFile);
            try {
                if (stopping || Thread.currentThread().isInterrupted()) {
                    PostgresEngine.shutdown(pgBinDir, dataDir);
                    PostgresEngine.killPid(pgPid);
                    return false;
                }
                PostgresEngine.applyOnlineBootstrapSql(
                        dataDir.toPath(), name, safeUser, config.getPassword(), config, tlsBundle, startedCaPath);

                boolean ready = false;
                boolean abortedForShutdown = false;
                for (int i = 0; i < 20; i++) {
                    if (stopping || Thread.currentThread().isInterrupted()) {
                        abortedForShutdown = true;
                        break;
                    }
                    if (!PostgresEngine.isPidAlive(pgPid)) {
                        break;
                    }
                    if (checkDatabaseResponsiveOnce(name, config, startedCaPath, tlsBundle)) {
                        ready = true;
                        break;
                    }
                    try {
                        Thread.sleep(250);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        abortedForShutdown = true;
                        break;
                    }
                }
                if (abortedForShutdown || !ready) {
                    PostgresEngine.shutdown(pgBinDir, dataDir);
                    PostgresEngine.killPid(pgPid);
                    if (abortedForShutdown) {
                        return false;
                    }
                    String details = readTailFromOffset(errLogFile, logOffset);
                    throw new RuntimeException("PostgreSQL process for " + name
                            + " failed healthcheck on port " + config.getPort() + details);
                }
            } catch (Exception e) {
                PostgresEngine.shutdown(pgBinDir, dataDir);
                PostgresEngine.killPid(pgPid);
                throw e;
            }

            boolean abortedForShutdown = false;
            synchronized (portCheckLock) {
                if (stopping || Thread.currentThread().isInterrupted()) {
                    abortedForShutdown = true;
                } else {
                    activeProcesses.remove(name);
                    activePgPids.put(name, pgPid);
                    activeConfigs.put(name, config.copy());
                    if (startedCaPath != null) {
                        activeCaPaths.put(name, startedCaPath);
                    } else {
                        activeCaPaths.remove(name);
                    }
                    if (tlsBundle != null) {
                        activeTlsBundles.put(name, tlsBundle);
                    } else {
                        activeTlsBundles.remove(name);
                    }
                    if (tlsFingerprints != null) {
                        activeTlsFingerprints.put(name, tlsFingerprints);
                    } else {
                        activeTlsFingerprints.remove(name);
                    }
                }
            }
            if (abortedForShutdown) {
                PostgresEngine.shutdown(pgBinDir, dataDir);
                PostgresEngine.killPid(pgPid);
                return false;
            }
            System.out.println("Database " + name + " (PostgreSQL) successfully started!");
            return true;
        }

        PostgresEngine.applyBootstrapSql(pgBinDir, dataDir.toPath(), name, safeUser, config.getPassword());

        Path socketDir = PostgresEngine.resolveSocketDir();
        boolean hasPassword = config.getPassword() != null && config.getPassword().length > 0;
        PostgresEngine.writePostgresqlConf(dataDir.toPath().resolve("postgresql.conf"), config, socketDir, tlsBundle);
        PostgresEngine.writePgHbaConf(dataDir.toPath().resolve("pg_hba.conf"), config, hasPassword);

        File errLogFile = prepareErrorLogFile(dataDir, "postgres_error.log");
        long logOffset = errLogFile.exists() ? errLogFile.length() : 0L;

        LogManager.debug("Launching PostgreSQL daemon for '" + name + "' at " + dataDir.getAbsolutePath());
        ProcessBuilder pb = new ProcessBuilder(
                pgExe.getAbsolutePath(),
                "-D", dataDir.getAbsolutePath());
        pb.directory(dataDir.getAbsoluteFile());
        LogManager.configureProcessTimezone(pb.environment());
        PostgresEngine.configureLibraryEnvironment(pb.environment(), pgBinDir);
        pb.redirectOutput(ProcessBuilder.Redirect.appendTo(errLogFile));
        pb.redirectErrorStream(true);
        Process proc = pb.start();
        boolean started = false;
        boolean abortedForShutdown = false;
        for (int i = 0; i < 60; i++) {
            if (stopping || Thread.currentThread().isInterrupted()) {
                abortedForShutdown = true;
                break;
            }
            if (!proc.isAlive()) {
                break;
            }
            if (checkDatabaseResponsiveOnce(name, config, startedCaPath, tlsBundle) && proc.isAlive()) {
                started = true;
                break;
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                abortedForShutdown = true;
                break;
            }
        }

        if (!started || abortedForShutdown) {
            terminateUnregisteredProcess(name, config, proc, null, startedCaPath, tlsBundle);
            if (abortedForShutdown) {
                return false;
            }
            String details = readTailFromOffset(errLogFile, logOffset);
            throw new RuntimeException("PostgreSQL process for " + name
                    + " failed to start on port " + config.getPort() + details);
        }

        synchronized (portCheckLock) {
            if (stopping || Thread.currentThread().isInterrupted()) {
                abortedForShutdown = true;
            } else {
                activeProcesses.put(name, proc);
                activeConfigs.put(name, config.copy());
                if (startedCaPath != null) {
                    activeCaPaths.put(name, startedCaPath);
                } else {
                    activeCaPaths.remove(name);
                }
                if (tlsBundle != null) {
                    activeTlsBundles.put(name, tlsBundle);
                } else {
                    activeTlsBundles.remove(name);
                }
                if (tlsFingerprints != null) {
                    activeTlsFingerprints.put(name, tlsFingerprints);
                } else {
                    activeTlsFingerprints.remove(name);
                }
            }
        }
        if (abortedForShutdown) {
            terminateUnregisteredProcess(name, config, proc, null, startedCaPath, tlsBundle);
            return false;
        }
        System.out.println("Database " + name + " (PostgreSQL) successfully started!");
        return true;
    }

    private static void waitForDescendantsToExit(List<ProcessHandle> descendants) {
        boolean wasInterrupted = Thread.interrupted();
        try {
            for (ProcessHandle ph : descendants) {
                if (!ph.isAlive()) {
                    continue;
                }
                try {
                    ph.onExit().get(5, TimeUnit.SECONDS);
                } catch (InterruptedException ie) {
                    wasInterrupted = true;
                } catch (Exception ignored) {
                }
                if (ph.isAlive()) {
                    ph.destroyForcibly();
                    try {
                        ph.onExit().get(2, TimeUnit.SECONDS);
                    } catch (InterruptedException ie) {
                        wasInterrupted = true;
                    } catch (Exception ignored) {
                    }
                }
            }
        } finally {
            if (wasInterrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void terminateUnregisteredProcess(
            String name,
            DatabaseConfig config,
            Process proc,
            Path socketPath,
            Path caPath,
            TlsManager.TlsBundle tlsBundle) {
        boolean wasInterrupted = Thread.interrupted();
        List<ProcessHandle> descendants = List.of();
        try {
            try {
                descendants = proc.descendants().toList();
            } catch (Exception ignored) {
            }
            if (proc.isAlive()) {
                if (config.isPostgres()) {
                    PostgresEngine.shutdown(getPostgresBinariesDir(), new File(databasesDir, name));
                } else if (config.isRedisFamily()) {
                    RedisEngine.shutdown(name, config, tlsBundle, caPath);
                }
                try {
                    proc.waitFor(10, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    wasInterrupted = true;
                }
            }
            if (proc.isAlive()) {
                proc.destroy();
                try {
                    if (!proc.waitFor(10, TimeUnit.SECONDS)) {
                        proc.destroyForcibly();
                        proc.waitFor(5, TimeUnit.SECONDS);
                    }
                } catch (InterruptedException ignored) {
                    wasInterrupted = true;
                    proc.destroyForcibly();
                }
            }
            waitForDescendantsToExit(descendants);
        } finally {
            if (!BinaryManager.isWindows()) {
                try {
                    Path sp = config.isPostgres()
                            ? PostgresEngine.resolveSocketFile(config.getPort())
                            : socketPath;
                    if (sp != null) {
                        Files.deleteIfExists(sp);
                    }
                } catch (IOException ignored) {
                }
            }
            if (config.isRedisFamily()) {
                try {
                    Files.deleteIfExists(new File(new File(databasesDir, name), "redis.pid").toPath());
                } catch (IOException ignored) {
                }
            }
            if (wasInterrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    public void stopDatabase(String name) {
        Object dbLock = dbLocks.computeIfAbsent(name, k -> new Object());
        synchronized (dbLock) {
            Process proc;
            Long pgPid;
            DatabaseConfig config;
            Path caPath;
            TlsManager.TlsBundle tlsBundle;
            synchronized (portCheckLock) {
                if (!activeProcesses.containsKey(name) && !activePgPids.containsKey(name)) {
                    System.out.println("Database " + name + " is not running (already stopped).");
                    return;
                }
                proc = activeProcesses.remove(name);
                pgPid = activePgPids.remove(name);
                config = activeConfigs.remove(name);
                caPath = activeCaPaths.remove(name);
                tlsBundle = activeTlsBundles.remove(name);
                activeTlsFingerprints.remove(name);
            }
            if (proc == null && pgPid != null) {
                try {
                    System.out.println("Stopping database: " + name + "...");
                    PostgresEngine.shutdown(getPostgresBinariesDir(), new File(databasesDir, name));
                    for (int i = 0; i < 10 && PostgresEngine.isPidAlive(pgPid); i++) {
                        Thread.sleep(500);
                    }
                    if (PostgresEngine.isPidAlive(pgPid)) {
                        PostgresEngine.killPid(pgPid);
                    }
                    System.out.println("Database " + name + " stopped.");
                } catch (Exception e) {
                    PostgresEngine.killPid(pgPid);
                    System.err.println("Failed to stop database " + name + ": " + e.getMessage());
                }
                return;
            }
            if (proc != null) {
                List<ProcessHandle> descendants = List.of();
                try {
                    System.out.println("Stopping database: " + name + "...");
                    try {
                        descendants = proc.descendants().toList();
                    } catch (Exception ignored) {
                    }
                    if (config != null && proc.isAlive()) {
                        if (config.isRedisFamily()) {
                            LogManager.debug("Sending graceful SHUTDOWN SAVE to " + config.displayEngine()
                                    + " '" + name + "' on port " + config.getPort());
                            RedisEngine.shutdown(name, config, tlsBundle, caPath);
                        } else if (config.isPostgres()) {
                            LogManager.debug("Sending graceful pg_ctl fast stop to PostgreSQL '" + name
                                    + "' on port " + config.getPort());
                            PostgresEngine.shutdown(getPostgresBinariesDir(), new File(databasesDir, name));
                        } else {
                            String osExt = BinaryManager.isWindows() ? ".exe" : "";
                            File mysqladmin = new File(new File(binariesDir, "bin"), "mysqladmin" + osExt);
                            if (!mysqladmin.exists()) {
                                mysqladmin = new File(new File(binariesDir, "bin"), "mariadb-admin" + osExt);
                            }
                            if (mysqladmin.exists()) {
                                ClientTarget target = resolveInternalClientTarget(name, config, caPath);
                                Path myCnf = SecurityUtils.createSecureTempFile("myadmin_", ".cnf");
                                try {
                                    SecurityUtils.writeMyCnf(myCnf, config.getPassword(), target.sslCa(),
                                            target.verifyServerCert());
                                    LogManager.debug(
                                            "Sending graceful shutdown to '" + name + "' via mysqladmin on port "
                                                    + config.getPort());
                                    List<String> cmd = new ArrayList<>();
                                    cmd.add(mysqladmin.getAbsolutePath());
                                    cmd.add("--defaults-file=" + myCnf.toAbsolutePath());
                                    cmd.addAll(target.transportArgs());
                                    cmd.add("-u");
                                    cmd.add("root");
                                    cmd.add("shutdown");
                                    ProcessBuilder pb = new ProcessBuilder(cmd);
                                    BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                                    pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                                    pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                                    Process p = pb.start();
                                    if (!p.waitFor(10, TimeUnit.SECONDS)) {
                                        p.destroyForcibly();
                                    }
                                } finally {
                                    Files.deleteIfExists(myCnf);
                                }
                            } else {
                                try {
                                    executeSqlSecurely(name, config, "SHUTDOWN;", "root", config.getPassword(), caPath);
                                } catch (Exception ignored) {
                                }
                            }
                        }
                        proc.waitFor(10, TimeUnit.SECONDS);
                    }
                    if (proc.isAlive()) {
                        proc.destroy();
                        if (!proc.waitFor(10, TimeUnit.SECONDS)) {
                            proc.destroyForcibly();
                            proc.waitFor(5, TimeUnit.SECONDS);
                        }
                    }
                    waitForDescendantsToExit(descendants);
                    if (!BinaryManager.isWindows() && config != null) {
                        try {
                            Path socketPath = config.isPostgres()
                                    ? PostgresEngine.resolveSocketFile(config.getPort())
                                    : SecurityUtils.resolveUnixSocketPath(config.getPort(), name);
                            Files.deleteIfExists(socketPath);
                        } catch (Exception ignored) {
                        }
                    }
                    if (config != null && config.isRedisFamily()) {
                        try {
                            Files.deleteIfExists(new File(new File(databasesDir, name), "redis.pid").toPath());
                        } catch (Exception ignored) {
                        }
                    }
                    System.out.println("Database " + name + " stopped.");
                } catch (Exception e) {
                    proc.destroyForcibly();
                    System.err.println("Failed to stop database " + name + ": " + e.getMessage());
                }
            }
        }
    }

    public void stopAll() {
        stopping = true;
        watchdogExecutor.shutdownNow();
        try {
            watchdogExecutor.awaitTermination(20, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        while (true) {
            List<String> names;
            synchronized (portCheckLock) {
                Set<String> merged = new LinkedHashSet<>(activeProcesses.keySet());
                merged.addAll(activePgPids.keySet());
                names = new ArrayList<>(merged);
            }
            if (names.isEmpty()) {
                break;
            }
            for (String name : names) {
                stopDatabase(name);
            }
        }
    }
}
