package handler_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	repo "github.com/Tencent/WeKnora/internal/application/repository"
	"github.com/Tencent/WeKnora/internal/application/service"
	"github.com/Tencent/WeKnora/internal/config"
	"github.com/Tencent/WeKnora/internal/handler"
	"github.com/Tencent/WeKnora/internal/middleware"
	"github.com/Tencent/WeKnora/internal/types"
	"github.com/Tencent/WeKnora/internal/types/interfaces"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// Native-owned fixture. Only the tables exercised by the read-only routes
// are installed, from the checked-out migrations in the disposable cluster.
func installWorkspaceResources(t *testing.T, ctx context.Context, pool *sql.DB) {
	t.Helper()
	root := os.Getenv("HB_TEST_NATIVE_MIGRATIONS")
	if !filepath.IsAbs(root) {
		t.Fatal("missing native migration directory")
	}
	run := func(q string) {
		t.Helper()
		if _, err := pool.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	read := func(version string) string {
		b, err := os.ReadFile(filepath.Join(root, version+".up.sql"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, item := range []struct{ version, table string }{
		{"000000_init", "knowledge_bases"}, {"000000_init", "knowledges"},
		{"000012_organizations", "organizations"}, {"000012_organizations", "kb_shares"},
		{"000045_org_tenant_members", "organization_tenant_members"}, {"000050_user_kb_pins", "user_kb_pins"},
	} {
		prefix := "CREATE TABLE IF NOT EXISTS " + item.table + " ("
		_, body, ok := strings.Cut(read(item.version), prefix)
		body, _, end := strings.Cut(body, "\n);")
		if !ok || !end {
			t.Fatalf("missing table %s", item.table)
		}
		run(strings.ReplaceAll(prefix+body+"\n);", "uuid_generate_v4()", "gen_random_uuid()"))
	}
	run(read("000046_org_owner_tenant_id"))
	for _, pair := range [][2]string{{"000001_agent", "is_temporary"}, {"000001_agent", "type"}, {"000043_tenant_rbac", "creator_id"}} {
		prefix := "ALTER TABLE knowledge_bases ADD COLUMN IF NOT EXISTS " + pair[1] + " "
		_, body, ok := strings.Cut(read(pair[0]), prefix)
		body, _, end := strings.Cut(body, ";")
		if !ok || !end {
			t.Fatal("missing knowledge column")
		}
		run(prefix + body + ";")
	}
	run(`INSERT INTO knowledge_bases(id,tenant_id,name,is_temporary,embedding_model_id,summary_model_id,rerank_model_id) VALUES
 ('40100000-0000-4000-8000-000000000001',1,'合成归属空间资料',false,'','',''),
 ('40100000-0000-4000-8000-000000000002',2,'合成公共资料目录',false,'','',''),
 ('40100000-0000-4000-8000-000000000003',2,'合成临时资料',true,'','','');
 INSERT INTO knowledges(tenant_id,knowledge_base_id,type,title,source,parse_status)
 VALUES(2,'40100000-0000-4000-8000-000000000002','file','合成目录条目','fixture','pending')`)
	if os.Getenv("HB_TEST_SELECTED") == "isolated" {
		run(`INSERT INTO knowledge_bases(id,tenant_id,name,is_temporary,embedding_model_id,summary_model_id,rerank_model_id)
 VALUES ('40100000-0000-4000-8000-000000000004',3,'合成部门三目录',false,'','','')`)
	}
}

func mountWorkspaceReads(router *gin.Engine, db *gorm.DB, cfg *config.Config, accounts interfaces.UserService, tenants interfaces.TenantService, auth gin.HandlerFunc) {
	kbs, docs, chunks := repo.NewKnowledgeBaseRepository(db), repo.NewKnowledgeRepository(db), repo.NewChunkRepository(db)
	orgs, shares, agents := repo.NewOrganizationRepository(db), repo.NewKBShareRepository(db), repo.NewAgentShareRepository(db)
	users := repo.NewUserRepository(db)
	shared := service.NewKBShareService(shares, orgs, kbs, docs, chunks, nil)
	agentShares := service.NewAgentShareService(agents, repo.NewTenantDisabledSharedAgentRepository(db), orgs, repo.NewCustomAgentRepository(db), users, repo.NewWebSearchProviderRepository(db), kbs)
	directory := service.NewOrganizationService(orgs, users, shares, agents)
	resources := service.NewKnowledgeBaseService(kbs, docs, chunks, shares, shared, nil, nil, nil, repo.NewTenantRepository(db), nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	kb := handler.NewKnowledgeBaseHandler(cfg, resources, nil, shared, agentShares, nil, nil, accounts, nil, nil, nil)
	org := handler.NewOrganizationHandler(directory, shared, agentShares, nil, accounts, tenants, resources, docs, chunks)
	read := router.Group("/api/v1", auth, func(c *gin.Context) {
		// This isolated browser accepts human logins only. Do not enable key routes.
		if _, ok := types.TenantAPIKeyScopeFromContext(c.Request.Context()); ok || c.GetString(types.UserIDContextKey.String()) == "" {
			c.AbortWithStatus(403)
			return
		}
		c.Next()
	}, middleware.RequireRole(types.TenantRoleViewer, cfg))
	read.GET("/knowledge-bases", kb.ListKnowledgeBases)
	read.GET("/knowledge-bases/:id", middleware.RequireKBAccess(middleware.KBIDFromParam("id"), types.OrgRoleViewer, resources, shared, agentShares, cfg), kb.GetKnowledgeBase)
	read.GET("/organizations", org.ListMyOrganizations)
	read.GET("/shared-knowledge-bases", org.ListSharedKnowledgeBases)
}
