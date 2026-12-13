package main

import (
	"clustron-backend/internal"
	"clustron-backend/internal/ansible"
	"clustron-backend/internal/auth"
	"clustron-backend/internal/casbin"
	"clustron-backend/internal/config"
	"clustron-backend/internal/cors"
	"clustron-backend/internal/group"
	"clustron-backend/internal/group/ldapgroup"
	"clustron-backend/internal/grouprole"
	"clustron-backend/internal/job"
	"clustron-backend/internal/jwt"
	"clustron-backend/internal/ldap"
	"clustron-backend/internal/membership"
	"clustron-backend/internal/module"
	"clustron-backend/internal/redis"
	"clustron-backend/internal/setting"
	"clustron-backend/internal/slurm"
	"clustron-backend/internal/system"
	"clustron-backend/internal/systemgroup"
	"clustron-backend/internal/trace"
	"clustron-backend/internal/user"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	databaseutil "github.com/NYCU-SDC/summer/pkg/database"
	logutil "github.com/NYCU-SDC/summer/pkg/log"
	"github.com/NYCU-SDC/summer/pkg/middleware"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.6.1"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

var AppName = "no-app-name"

var Version = "no-version"

var BuildTime = "no-build-time"

var CommitHash = "no-commit-hash"

var Environment = "no-env"

func main() {
	AppName = os.Getenv("APP_NAME")
	if AppName == "" {
		AppName = "clustron-backend"
	}

	if BuildTime == "no-build-time" {
		now := time.Now()
		BuildTime = "not provided (now: " + now.Format(time.RFC3339) + ")"
	}

	Environment = os.Getenv("ENV")
	if Environment == "" {
		Environment = "no-env"
	}

	appMetadata := []zap.Field{
		zap.String("app_name", AppName),
		zap.String("version", Version),
		zap.String("build_time", BuildTime),
		zap.String("commit_hash", CommitHash),
		zap.String("environment", Environment),
	}

	cfg, cfgLog := config.Load()
	err := cfg.Validate()
	if err != nil {
		if errors.Is(err, config.ErrDatabaseURLRequired) {
			title := "Database URL is required"
			message := "Please set the DATABASE_URL environment variable or provide a config file with the database_url key."
			message = EarlyApplicationFailed(title, message)
			log.Fatal(message)
		} else if errors.Is(err, config.ErrInvalidUserRole) {
			title := "Invalid user role"
			message := "Please check the user role in the config file, it should be one of the following: admin, user, or guest."
			message = EarlyApplicationFailed(title, message)
			log.Fatal(message)
		} else {
			log.Fatalf("Failed to validate config: %v, exiting...", err)
		}
	}

	logger, err := initLogger(&cfg, appMetadata)
	if err != nil {
		log.Fatalf("Failed to initialize logger: %v, exiting...", err)
	}

	cfgLog.FlushToZap(logger)

	if cfg.Secret == config.DefaultSecret && !cfg.Debug {
		logger.Warn("Default secret detected in production environment, replace it with a secure random string")
		cfg.Secret = uuid.New().String()
	}

	logger.Info("Application initialization", zap.Bool("debug", cfg.Debug), zap.String("host", cfg.Host), zap.String("port", cfg.Port))

	logger.Info("Starting database migration...")

	err = databaseutil.MigrationUp(cfg.MigrationSource, cfg.DatabaseURL, logger)
	if err != nil {
		logger.Fatal("Failed to run database migration", zap.Error(err))
	}

	dbPool, err := initDatabasePool(cfg.DatabaseURL)
	if err != nil {
		logger.Fatal("Failed to initialize database pool", zap.Error(err))
	}
	defer dbPool.Close()

	ldapClient, err := ldap.NewClient(&cfg.LDAP, logger)
	if err != nil {
		logger.Fatal("Failed to initialize LDAP client", zap.Error(err))
	}
	err = ldapClient.Validate()
	if err != nil {
		logger.Fatal("Failed to validate LDAP connection", zap.Error(err))
	}
	defer ldapClient.Close()

	if ldapClient.Config.ExternalScheme() != ldap.SchemeLDAPS {
		logger.Warn("ldap_external_scheme is not ldaps, users may not login to nodes using password",
			zap.String("scheme", ldapClient.Config.ExternalScheme()))
	}

	if ldapClient.Config.LDAPCACertFile == "" {
		logger.Warn("ldap_ca_cert_file is not set, nodes will encrypt the LDAP connection without verifying the server")
	}

	shutdown, err := initOpenTelemetry(AppName, Version, BuildTime, CommitHash, cfg.OtelCollectorUrl)
	if err != nil {
		logger.Fatal("Failed to initialize OpenTelemetry", zap.Error(err))
	}

	validator := internal.NewValidator(cfg.LinuxUsernameBlacklist)
	problemWriter := internal.NewProblemWriter()

	// Querier
	settingQuerier := setting.New(dbPool)
	jwtQuerier := jwt.New(dbPool)

	// Service
	redisService := redis.NewService(logger, cfg.RedisURL)
	userService := user.NewService(logger, cfg.PresetUser, dbPool, ldapClient)
	jwtService := jwt.NewService(logger, cfg.Secret, cfg.OAuthProxySecret, 15*time.Minute, 24*time.Hour, jwtQuerier)
	authService := auth.NewService(logger, dbPool, userService, 15*time.Minute, cfg.PresetUser)
	settingService := setting.NewService(logger, settingQuerier, userService, ldapClient)
	ldapGroupService := ldapgroup.NewService(logger, dbPool)
	groupRoleService := grouprole.NewService(logger, ldapGroupService, ldapClient, dbPool)
	slurmEnabled := cfg.Slurm.SlurmTokenHelperURL != "" &&
		cfg.Slurm.SlurmTokenHelperAPIKey != "" &&
		cfg.Slurm.SlurmRestfulBaseURL != "" &&
		cfg.Slurm.SlurmRestfulVersion != "" &&
		cfg.Slurm.SlurmRootToken != ""
	slurmService := slurm.NewService(logger, cfg.Slurm, settingService, redisService)
	if !slurmEnabled {
		logger.Info("Slurm configuration is incomplete; Slurm-dependent operations will be unavailable")
	} else if err := slurmService.Probe(context.Background()); err != nil {
		logger.Warn("Slurm is configured but currently unavailable; Slurm-dependent operations will return HTTP 503",
			zap.Error(err))
	} else {
		logger.Info("Slurm availability probe succeeded")
	}
	memberService := membership.NewService(logger, dbPool, userService, groupRoleService, settingService, ldapGroupService, ldapClient, slurmEnabled, slurmService)
	groupService := group.NewService(logger, dbPool, userService, settingService, groupRoleService, memberService, ldapGroupService, ldapClient, slurmEnabled, slurmService)
	jobService := job.NewService(logger, slurmService, slurmEnabled)
	moduleService := module.NewService(logger, dbPool)
	ansibleService := ansible.NewService(logger, dbPool, cfg.LDAP)
	systemGroupService := systemgroup.NewService(logger, systemgroup.New(dbPool), ldapClient, settingService, userService, ansibleService, cfg.SystemGroupDenylist)

	// Set memberService in settingService after all dependencies are created
	settingService.SetMembershipService(memberService)

	// Handler
	userHandler := user.NewHandler(logger, validator, problemWriter, userService)
	authHandler := auth.NewHandler(cfg, logger, Environment, AppName, validator, problemWriter, userService, jwtService, jwtService, authService, settingService)
	jwtHandler := jwt.NewHandler(logger, validator, problemWriter, jwtService)
	settingHandler := setting.NewHandler(logger, validator, problemWriter, settingService, userService)
	groupHandler := group.NewHandler(logger, validator, problemWriter, groupService, memberService)
	groupRoleHandler := grouprole.NewHandler(logger, validator, problemWriter, groupRoleService)
	memberHandler := membership.NewHandler(logger, validator, problemWriter, memberService, userService)
	jobHandler := job.NewHandler(logger, validator, problemWriter, jobService, slurmService, slurmEnabled)
	moduleHandler := module.NewHandler(moduleService, validator, logger, problemWriter)
	ansibleHandler := ansible.NewHandler(ansibleService, validator, logger, problemWriter)
	systemGroupHandler := systemgroup.NewHandler(logger, validator, problemWriter, systemGroupService)
	systemStatusHandler := system.NewHandler(logger, userService, problemWriter)

	// Components
	enforcer := casbin.NewEnforcer(logger, cfg)

	// Middleware
	traceMiddleware := trace.NewMiddleware(logger, cfg.Debug)
	corsMiddleware := cors.NewMiddleware(logger, cfg.AllowOrigins)
	jwtMiddleware := jwt.NewMiddleware(jwtService, logger)
	roleMiddleware := auth.NewMiddleware(logger, enforcer, problemWriter)
	systemStatusMiddleware := system.NewMiddleware(logger, userService)

	// Basic Middleware (Tracing and Recover)
	basicMiddleware := middleware.NewSet(traceMiddleware.RecoverMiddleware)
	basicMiddleware = basicMiddleware.Append(traceMiddleware.TraceMiddleWare)

	// Auth Middleware (JWT and Role filtering)
	authMiddleware := middleware.NewSet(traceMiddleware.RecoverMiddleware)
	authMiddleware = authMiddleware.Append(traceMiddleware.TraceMiddleWare)
	authMiddleware = authMiddleware.Append(systemStatusMiddleware.EnsureSystemSetupMiddleware)
	authMiddleware = authMiddleware.Append(jwtMiddleware.HandlerFunc)
	authMiddleware = authMiddleware.Append(roleMiddleware.HandlerFunc)

	// HTTP Server
	mux := http.NewServeMux()

	// System status
	mux.HandleFunc("GET /api/setup/status", basicMiddleware.HandlerFunc(systemStatusHandler.GetSystemInfoHandler))

	// Auth
	mux.HandleFunc("GET /api/login/oauth/{provider}", basicMiddleware.HandlerFunc(authHandler.Oauth2Start))
	mux.HandleFunc("GET /api/oauth/{provider}/callback", basicMiddleware.HandlerFunc(authHandler.Callback))
	mux.HandleFunc("GET /api/oauth/debug/token", basicMiddleware.HandlerFunc(authHandler.DebugToken))
	mux.HandleFunc("GET /api/refreshToken/{refreshToken}", basicMiddleware.HandlerFunc(jwtHandler.RefreshToken))
	mux.HandleFunc("POST /api/bind/oauth/{provider}", authMiddleware.HandlerFunc(authHandler.BindLoginInfo))

	// Settings
	mux.HandleFunc("POST /api/onboarding", authMiddleware.HandlerFunc(settingHandler.OnboardingHandler))
	mux.HandleFunc("GET /api/settings", authMiddleware.HandlerFunc(settingHandler.GetUserSettingHandler))
	mux.HandleFunc("PUT /api/settings", authMiddleware.HandlerFunc(userHandler.UpdateFullNameHandler))
	mux.HandleFunc("PUT /api/password", authMiddleware.HandlerFunc(settingHandler.UpdatePasswordHandler))
	mux.HandleFunc("PUT /api/users/{user_id}/ldapBind", authMiddleware.HandlerFunc(settingHandler.BindLDAPUserHandler))

	// Public Key
	mux.HandleFunc("GET /api/publickey", authMiddleware.HandlerFunc(settingHandler.GetUserPublicKeysHandler))
	mux.HandleFunc("POST /api/publickey", authMiddleware.HandlerFunc(settingHandler.AddUserPublicKeyHandler))
	mux.HandleFunc("DELETE /api/publickey", authMiddleware.HandlerFunc(settingHandler.DeletePublicKeyHandler))
	mux.HandleFunc("GET /api/publickey/import", authMiddleware.HandlerFunc(authHandler.ImportGithubKeysHandler))

	// Roles
	mux.HandleFunc("GET /api/roles", authMiddleware.HandlerFunc(groupRoleHandler.GetAllHandler))
	mux.HandleFunc("POST /api/roles", authMiddleware.HandlerFunc(groupRoleHandler.CreateHandler))
	mux.HandleFunc("PUT /api/roles/{role_id}", authMiddleware.HandlerFunc(groupRoleHandler.UpdateHandler))
	mux.HandleFunc("DELETE /api/roles/{role_id}", authMiddleware.HandlerFunc(groupRoleHandler.DeleteHandler))

	// Groups
	mux.HandleFunc("GET /api/groups", authMiddleware.HandlerFunc(groupHandler.GetAllHandler))
	mux.HandleFunc("POST /api/groups", authMiddleware.HandlerFunc(groupHandler.CreateHandler))
	mux.HandleFunc("PATCH /api/groups/{group_id}/title", authMiddleware.HandlerFunc(groupHandler.UpdateTitleHandler))
	mux.HandleFunc("PATCH /api/groups/{group_id}/description", authMiddleware.HandlerFunc(groupHandler.UpdateDescriptionHandler))
	mux.HandleFunc("DELETE /api/groups/{group_id}", authMiddleware.HandlerFunc(groupHandler.DeleteHandler))
	mux.HandleFunc("GET /api/groups/{group_id}", authMiddleware.HandlerFunc(groupHandler.GetByIDHandler))
	mux.HandleFunc("POST /api/groups/{group_id}/archive", authMiddleware.HandlerFunc(groupHandler.ArchiveHandler))
	mux.HandleFunc("POST /api/groups/{group_id}/unarchive", authMiddleware.HandlerFunc(groupHandler.UnarchiveHandler))
	mux.HandleFunc("POST /api/groups/{group_id}/transfer", authMiddleware.HandlerFunc(groupHandler.TransferGroupOwnerHandler))
	mux.HandleFunc("POST /api/groups/{group_id}/link", authMiddleware.HandlerFunc(groupHandler.CreateLinkHandler))
	mux.HandleFunc("PUT /api/groups/{group_id}/link/{link_id}", authMiddleware.HandlerFunc(groupHandler.UpdateLinkHandler))
	mux.HandleFunc("DELETE /api/groups/{group_id}/link/{link_id}", authMiddleware.HandlerFunc(groupHandler.DeleteLinkHandler))

	// Members
	mux.HandleFunc("GET /api/groups/{group_id}/members", authMiddleware.HandlerFunc(memberHandler.ListGroupMembersPagedHandler))
	mux.HandleFunc("POST /api/groups/{group_id}/members", authMiddleware.HandlerFunc(memberHandler.AddGroupMemberHandler))
	mux.HandleFunc("DELETE /api/groups/{group_id}/members/{user_id}", authMiddleware.HandlerFunc(memberHandler.RemoveGroupMemberHandler))
	mux.HandleFunc("PUT /api/groups/{group_id}/members/{user_id}", authMiddleware.HandlerFunc(memberHandler.UpdateGroupMemberHandler))
	mux.HandleFunc("GET /api/groups/{group_id}/pendingMembers", authMiddleware.HandlerFunc(memberHandler.ListPendingMembersPagedHandler))
	mux.HandleFunc("DELETE /api/groups/{group_id}/pendingMembers/{pending_id}", authMiddleware.HandlerFunc(memberHandler.RemovePendingMemberHandler))
	mux.HandleFunc("PUT /api/groups/{group_id}/pendingMembers/{pending_id}", authMiddleware.HandlerFunc(memberHandler.UpdatePendingMemberHandler))

	// Users
	mux.HandleFunc("GET /api/users/me", authMiddleware.HandlerFunc(userHandler.GetMeHandler))
	mux.HandleFunc("GET /api/users", authMiddleware.HandlerFunc(userHandler.ListUserHandler))
	mux.HandleFunc("PUT /api/users/{user_id}/globalRole", authMiddleware.HandlerFunc(userHandler.UpdateUserRoleHandler))

	// Servers (Ansible)
	mux.HandleFunc("GET /api/servers", authMiddleware.HandlerFunc(ansibleHandler.List))
	mux.HandleFunc("POST /api/servers", authMiddleware.HandlerFunc(ansibleHandler.AddNode))
	mux.HandleFunc("POST /api/servers/batch", authMiddleware.HandlerFunc(ansibleHandler.AddNodes))
	mux.HandleFunc("POST /api/servers/healthCheck", authMiddleware.HandlerFunc(ansibleHandler.HealthCheck))
	mux.HandleFunc("POST /api/servers/setup", authMiddleware.HandlerFunc(ansibleHandler.SetupAll))
	mux.HandleFunc("GET /api/servers/{server_id}", authMiddleware.HandlerFunc(ansibleHandler.GetByID))
	mux.HandleFunc("DELETE /api/servers/{server_id}", authMiddleware.HandlerFunc(ansibleHandler.Delete))
	mux.HandleFunc("POST /api/servers/{server_id}/reset", authMiddleware.HandlerFunc(ansibleHandler.ResetNode))
	mux.HandleFunc("PATCH /api/servers/{server_id}/role", authMiddleware.HandlerFunc(ansibleHandler.UpdateRole))
	mux.HandleFunc("GET /api/servers/{server_id}/allowedLoginGroups", authMiddleware.HandlerFunc(ansibleHandler.GetAllowedLoginGroups))
	mux.HandleFunc("PUT /api/servers/{server_id}/allowedLoginGroups", authMiddleware.HandlerFunc(ansibleHandler.UpdateAllowedLoginGroups))
	mux.HandleFunc("GET /api/partitions/{partition_name}/allowedGroups", authMiddleware.HandlerFunc(ansibleHandler.GetPartitionAllowedGroups))
	mux.HandleFunc("PUT /api/partitions/{partition_name}/allowedGroups", authMiddleware.HandlerFunc(ansibleHandler.UpdatePartitionAllowedGroups))

	// System Groups
	mux.HandleFunc("GET /api/systemGroups", authMiddleware.HandlerFunc(systemGroupHandler.ListHandler))
	mux.HandleFunc("POST /api/systemGroups", authMiddleware.HandlerFunc(systemGroupHandler.RegisterHandler))
	mux.HandleFunc("POST /api/systemGroups/discover", authMiddleware.HandlerFunc(systemGroupHandler.DiscoverHandler))
	mux.HandleFunc("GET /api/systemGroups/candidates", authMiddleware.HandlerFunc(systemGroupHandler.ListCandidatesHandler))
	mux.HandleFunc("DELETE /api/systemGroups/{id}", authMiddleware.HandlerFunc(systemGroupHandler.DeleteHandler))
	mux.HandleFunc("GET /api/systemGroups/{id}/members", authMiddleware.HandlerFunc(systemGroupHandler.ListMembersHandler))
	mux.HandleFunc("POST /api/systemGroups/{id}/members", authMiddleware.HandlerFunc(systemGroupHandler.AddMemberHandler))
	mux.HandleFunc("DELETE /api/systemGroups/{id}/members/{user_id}", authMiddleware.HandlerFunc(systemGroupHandler.RemoveMemberHandler))

	// Modules
	mux.HandleFunc("GET /api/modules", authMiddleware.HandlerFunc(moduleHandler.List))
	mux.HandleFunc("POST /api/modules", authMiddleware.HandlerFunc(moduleHandler.Create))
	mux.HandleFunc("GET /api/modules/{id}", authMiddleware.HandlerFunc(moduleHandler.Get))
	mux.HandleFunc("PUT /api/modules/{id}", authMiddleware.HandlerFunc(moduleHandler.Update))
	mux.HandleFunc("DELETE /api/modules/{id}", authMiddleware.HandlerFunc(moduleHandler.Delete))

	// Search
	mux.HandleFunc("GET /api/searchUser", authMiddleware.HandlerFunc(userHandler.SearchByIdentifierHandler))

	// Slurm
	mux.HandleFunc("GET /api/jobs", authMiddleware.HandlerFunc(jobHandler.GetAllJobsHandler))
	mux.HandleFunc("POST /api/jobs", authMiddleware.HandlerFunc(jobHandler.CreateHandler))
	mux.HandleFunc("GET /api/partitions", authMiddleware.HandlerFunc(jobHandler.GetPartitionsHandler))
	mux.HandleFunc("GET /api/jobs/counts", authMiddleware.HandlerFunc(jobHandler.GetJobStateHandler))

	if cfg.EnableInternalLogin {
		logger.Warn("Internal login is enabled, make sure to disable it in production environment")
		mux.HandleFunc("POST /api/internal/login", basicMiddleware.HandlerFunc(authHandler.InternalLogin))
	}

	// handle interrupt signal
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// CORS Middleware
	entrypoint := corsMiddleware.HandlerFunc(mux.ServeHTTP)

	srv := &http.Server{
		Addr:    cfg.Host + ":" + cfg.Port,
		Handler: entrypoint,
	}

	go func() {
		logger.Info("Starting listening request", zap.String("host", cfg.Host), zap.String("port", cfg.Port))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatal("Fail to start server with error", zap.Error(err))
		}
	}()

	// wait for context close
	<-ctx.Done()
	logger.Info("Shutting down gracefully...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("Server forced to shutdown", zap.Error(err))
	}

	otelCtx, otelCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer otelCancel()
	if err := shutdown(otelCtx); err != nil {
		logger.Error("Forced to shutdown OpenTelemetry", zap.Error(err))
	}

	logger.Info("Successfully shutdown")
}

func initLogger(cfg *config.Config, appMetadata []zap.Field) (*zap.Logger, error) {
	var err error
	var logger *zap.Logger
	if cfg.Debug {
		logger, err = logutil.ZapDevelopmentConfig().Build()
		if err != nil {
			return nil, err
		}
		logger.Info("Running in debug mode", appMetadata...)
	} else {
		logger, err = logutil.ZapProductionConfig().Build()
		if err != nil {
			return nil, err
		}

		logger = logger.With(appMetadata...)
	}
	defer func() {
		err := logger.Sync()
		if err != nil {
			zap.S().Errorw("Failed to sync logger", zap.Error(err))
		}
	}()

	return logger, nil
}

func initDatabasePool(databaseURL string) (*pgxpool.Pool, error) {
	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, err
	}

	dbPool, err := pgxpool.NewWithConfig(context.Background(), poolConfig)
	if err != nil {
		return nil, err
	}
	return dbPool, nil
}

func initOpenTelemetry(appName, version, buildTime, commitHash, otelCollectorUrl string) (func(context.Context) error, error) {
	ctx := context.Background()

	serviceName := semconv.ServiceNameKey.String(appName)
	serviceVersion := semconv.ServiceVersionKey.String(version)
	serviceNamespace := semconv.ServiceNamespaceKey.String("example")
	serviceCommitHash := semconv.ServiceVersionKey.String(commitHash)

	res, err := resource.New(ctx,
		resource.WithAttributes(
			serviceName,
			serviceVersion,
			serviceNamespace,
			serviceCommitHash,
		),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create resource: %w", err)
	}

	options := []sdktrace.TracerProviderOption{
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	}

	if otelCollectorUrl != "" {
		conn, err := initGrpcConn(otelCollectorUrl)
		if err != nil {
			return nil, fmt.Errorf("failed to create gRPC connection: %w", err)
		}

		traceExporter, err := otlptracegrpc.New(ctx, otlptracegrpc.WithGRPCConn(conn))
		if err != nil {
			return nil, fmt.Errorf("failed to create trace exporter: %w", err)
		}

		bsp := sdktrace.NewBatchSpanProcessor(traceExporter)
		options = append(options, sdktrace.WithSpanProcessor(bsp))
	}

	tracerProvider := sdktrace.NewTracerProvider(options...)

	otel.SetTracerProvider(tracerProvider)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	return tracerProvider.Shutdown, nil
}

func initGrpcConn(target string) (*grpc.ClientConn, error) {
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("failed to create gRPC connection: %w", err)
	}

	return conn, nil
}

func EarlyApplicationFailed(title, action string) string {
	result := `
-----------------------------------------
Application Failed to Start
-----------------------------------------

# What's wrong?
%s

# How to fix it?
%s

`

	result = fmt.Sprintf(result, title, action)
	return result
}
