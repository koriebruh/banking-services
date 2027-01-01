// Package test runs the use cases and workers against a real PostgreSQL and a real Kafka broker.
// The containers are started by the tests themselves, so a running Docker daemon is all they need.
package test

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"golang-clean-architecture/internal/config"
	accountgrpc "golang-clean-architecture/internal/gateway/grpc"
	"golang-clean-architecture/internal/gateway/grpc/pb"
	"golang-clean-architecture/internal/repository"
	"golang-clean-architecture/internal/usecase"

	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var (
	db     *gorm.DB
	log    = logrus.New()
	broker string
)

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(run(m))
}

func run(m *testing.M) int {
	pgPort, kafkaPort := freePort(), freePort()
	broker = "127.0.0.1:" + kafkaPort

	// Both containers belong to this run only; --rm plus "docker rm -f" cleans them up.
	pg := "transfer-test-pg-" + pgPort
	kafka := "transfer-test-kafka-" + kafkaPort
	defer exec.Command("docker", "rm", "-f", pg, kafka).Run()

	docker("run", "-d", "--rm", "--name", pg, "-p", "127.0.0.1:"+pgPort+":5432",
		"-e", "POSTGRES_HOST_AUTH_METHOD=trust", "postgres:16-alpine")
	docker("run", "-d", "--rm", "--name", kafka, "-p", broker+":9092",
		"-e", "KAFKA_NODE_ID=1",
		"-e", "KAFKA_PROCESS_ROLES=broker,controller",
		"-e", "KAFKA_CONTROLLER_QUORUM_VOTERS=1@localhost:9093",
		"-e", "KAFKA_LISTENERS=PLAINTEXT://0.0.0.0:9092,CONTROLLER://0.0.0.0:9093",
		"-e", "KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://"+broker,
		"-e", "KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=PLAINTEXT:PLAINTEXT,CONTROLLER:PLAINTEXT",
		"-e", "KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER",
		"-e", "KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1",
		"-e", "KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS=0",
		"-e", "CLUSTER_ID=MkU3OEVBNTcwNTJENDM2Qk",
		"confluentinc/cp-kafka:7.7.1")

	dsn := "host=127.0.0.1 user=postgres dbname=postgres sslmode=disable port=" + pgPort
	waitFor("postgres", func() (err error) {
		db, err = gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
		return err
	})
	migrate()
	return m.Run()
}

func docker(args ...string) {
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		panic(fmt.Sprintf("docker %s: %v\n%s", args[0], err, out))
	}
}

func waitFor(what string, ready func() error) {
	var err error
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if err = ready(); err == nil {
			return
		}
	}
	panic(fmt.Sprintf("%s not ready: %v", what, err))
}

func freePort() string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

// migrate runs the same files as the container's entrypoint.
func migrate() {
	files, _ := filepath.Glob("../db/migrations/*.up.sql")
	sort.Strings(files)
	if len(files) == 0 {
		panic("no migrations found")
	}
	for _, f := range files {
		sql, err := os.ReadFile(f)
		if err != nil {
			panic(err)
		}
		if err := db.Exec(string(sql)).Error; err != nil {
			panic(fmt.Sprintf("%s: %v", f, err))
		}
	}
}

// ----------------------------------------------------------------------------
// account-service stand-in: a real gRPC server that answers like AccountGrpcServiceImpl
// ----------------------------------------------------------------------------

type account struct {
	owner  string // empty: a server that does not tell the owner
	status string
}

type accountServer struct {
	pb.UnimplementedAccountGrpcServiceServer
	accounts map[string]account
}

func (s *accountServer) ValidateAccount(_ context.Context, r *pb.ValidateAccountRequest) (*pb.ValidateAccountResponse, error) {
	a, ok := s.accounts[r.AccountNumber]
	if !ok {
		return &pb.ValidateAccountResponse{Reason: "ACCOUNT_NOT_FOUND"}, nil
	}
	if a.status != "ACTIVE" {
		return &pb.ValidateAccountResponse{Reason: a.status}, nil
	}
	return &pb.ValidateAccountResponse{Valid: true}, nil
}

func (s *accountServer) GetAccountDetail(_ context.Context, r *pb.GetAccountDetailRequest) (*pb.AccountDetailResponse, error) {
	a, ok := s.accounts[r.AccountNumber]
	if !ok {
		return nil, status.Error(codes.NotFound, "Account not found: "+r.AccountNumber)
	}
	return &pb.AccountDetailResponse{AccountNumber: r.AccountNumber, UserId: a.owner, Status: a.status}, nil
}

func newUseCase(t *testing.T, accounts map[string]account) *usecase.TransferUseCase {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	pb.RegisterAccountGrpcServiceServer(server, &accountServer{accounts: accounts})
	go server.Serve(l)
	t.Cleanup(server.Stop)

	client, err := accountgrpc.NewAccountGrpcClient(l.Addr().String(), log)
	if err != nil {
		t.Fatal(err)
	}
	return usecase.NewTransferUseCase(db, log, config.NewValidator(viper.New()),
		repository.NewTransferRepository(log), nil, client)
}

// number returns an account number no other test uses.
func number() string {
	digits := strings.Map(func(r rune) rune { return '0' + r%10 }, strings.ReplaceAll(uuid.NewString(), "-", ""))
	return digits[:10]
}

func count(t *testing.T, sql string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := db.Raw(sql, args...).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}
