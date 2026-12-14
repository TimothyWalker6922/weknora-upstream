package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Tencent/WeKnora/internal/types"
	"github.com/pgvector/pgvector-go"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Binding is the HB approval snapshot digest. Text hashes follow page order.
type Version struct {
	Binding string
	Hashes  []string
}
type Part struct {
	Text   string
	Vector []float32
}
type Query struct {
	Text      string
	Embedding []float32
	TopK      int
}

// One-based ordinals in the signed generation. No native text is returned.
type Hits struct{ Keywords, Vector []int }
type Command struct {
	Query             *Query `json:",omitempty"`
	Library           string
	Operation         string
	Previous, Current *Version
	Parts             []Part
}
type envelope struct {
	Command
	Expires int64
	Nonce   string
}

const route = "/internal/reviewed-index/v1"
const maxMessage = 32 << 20

func signatureInput(kind string, data []byte) []byte {
	sum := sha256.Sum256(data)
	return append([]byte("hb.reviewed-index.v1/"+kind+"/"), sum[:]...)
}
func generation(library string, v *Version) string {
	data, _ := json.Marshal([]any{library, v.Binding, v.Hashes})
	sum := sha256.Sum256(data)
	return "hb." + hex.EncodeToString(sum[:20])
}

var bookID = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

func reviewed(library string, v *Version) (*ReviewedVersion, error) {
	if v == nil {
		return nil, nil
	}
	if len(v.Hashes) == 0 || len(v.Hashes) > 65536 || len(v.Binding) != 64 {
		return nil, ErrReviewedVersion
	}
	if _, e := hex.DecodeString(v.Binding); e != nil || strings.ToLower(v.Binding) != v.Binding {
		return nil, ErrReviewedVersion
	}
	id := generation(library, v)
	out := &ReviewedVersion{KnowledgeID: id, Chunks: map[string][32]byte{}}
	for i, h := range v.Hashes {
		b, e := hex.DecodeString(h)
		if e != nil || len(b) != 32 || strings.ToLower(h) != h {
			return nil, ErrReviewedVersion
		}
		out.Chunks[fmt.Sprintf("%s.%d", id, i+1)] = [32]byte(b)
	}
	return out, nil
}

// Do not mount on a browser router. The listener is a protected local socket.
// The configured coordinator key has authority over this one native library.
func ReviewedHandler(db *gorm.DB, library string, verify ed25519.PublicKey, sign ed25519.PrivateKey) (http.Handler, error) {
	if db == nil || !bookID.MatchString(library) || len(verify) != 32 || len(sign) != 64 || bytes.Equal(verify, sign[32:]) {
		return nil, ErrReviewedVersion
	}
	db = db.Session(&gorm.Session{Logger: logger.Discard})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.RequestURI != route || r.ContentLength <= 0 || r.ContentLength > maxMessage {
			w.WriteHeader(400)
			return
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMessage))
		sig, err := hex.DecodeString(r.Header.Get("X-Index-Signature"))
		if e != nil || err != nil || !ed25519.Verify(verify, signatureInput("command", raw), sig) || !utf8.Valid(raw) {
			w.WriteHeader(403)
			return
		}
		var x envelope
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&x) != nil || d.Decode(new(any)) != io.EOF || x.Library != library || len(x.Nonce) != 48 || x.Expires <= time.Now().Unix() || x.Expires > time.Now().Unix()+30 {
			w.WriteHeader(403)
			return
		}
		if _, err = hex.DecodeString(x.Nonce); err != nil {
			w.WriteHeader(403)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), time.Unix(x.Expires, 0))
		defer cancel()
		var state string
		err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if e := tx.Exec("DELETE FROM public.hb_index_nonce WHERE expires_at<=clock_timestamp()").Error; e != nil {
				return e
			}
			res := tx.Exec("INSERT INTO public.hb_index_nonce SELECT ?,to_timestamp(?) WHERE clock_timestamp()<to_timestamp(?) ON CONFLICT DO NOTHING", x.Nonce, x.Expires, x.Expires)
			if res.Error != nil || res.RowsAffected != 1 {
				return ErrReviewedVersion
			}
			err := tx.Transaction(func(inner *gorm.DB) error {
				var e error
				state, e = (&pgRepository{db: inner}).command(ctx, x.Command)
				return e
			})
			if errors.Is(err, ErrReviewedVersion) {
				state = "refused"
				return nil
			}
			return err
		})
		if err != nil {
			w.WriteHeader(503)
			return
		}
		b := []byte(state)
		w.Header().Set("X-Index-Signature", hex.EncodeToString(ed25519.Sign(sign, signatureInput("receipt/"+x.Nonce, b))))
		_, _ = w.Write(b)
	}), nil
}

func (g *pgRepository) command(ctx context.Context, c Command) (string, error) {
	if c.Operation == "search" {
		return g.searchReviewed(ctx, c)
	}
	if c.Query != nil {
		return "", ErrReviewedVersion
	}
	old, e := reviewed(c.Library, c.Previous)
	if e != nil {
		return "", e
	}
	next, e := reviewed(c.Library, c.Current)
	if e != nil || next == nil || c.Operation != "publish" && old != nil || c.Operation != "stage" && len(c.Parts) != 0 {
		return "", ErrReviewedVersion
	}
	switch c.Operation {
	case "stage":
		if len(c.Parts) != len(next.Chunks) {
			return "", ErrReviewedVersion
		}
		rows := make([]pgVector, len(c.Parts))
		for i, p := range c.Parts {
			key := fmt.Sprintf("%s.%d", next.KnowledgeID, i+1)
			if len(p.Vector) != 2560 || strings.TrimSpace(p.Text) == "" || strings.ContainsRune(p.Text, 0) || sha256.Sum256([]byte(p.Text)) != next.Chunks[key] {
				return "", ErrReviewedVersion
			}
			valid := false
			for _, f := range p.Vector {
				if f < -65504 || f > 65504 {
					return "", ErrReviewedVersion
				}
				if f > 1e-6 || f < -1e-6 {
					valid = true
				}
			}
			if !valid {
				return "", ErrReviewedVersion
			}
			rows[i] = pgVector{SourceID: key, ChunkID: key, KnowledgeBaseID: c.Library, KnowledgeID: next.KnowledgeID, SourceType: int(types.ChunkSourceType), Content: p.Text, Embedding: pgvector.NewHalfVector(p.Vector), Dimension: 2560}
		}
		res := g.db.Exec("INSERT INTO public.hb_index_generation VALUES (?,?,'building') ON CONFLICT DO NOTHING", c.Library, next.KnowledgeID)
		if res.Error != nil {
			return "", res.Error
		}
		if res.RowsAffected != 1 {
			return "", ErrReviewedVersion
		}
		if e := g.db.CreateInBatches(rows, 128).Error; e != nil {
			return "", e
		}
		res = g.db.Exec("UPDATE public.hb_index_generation SET state='sealed' WHERE library=? AND generation=? AND state='building'", c.Library, next.KnowledgeID)
		if res.Error != nil {
			return "", res.Error
		}
		if res.RowsAffected != 1 {
			return "", ErrReviewedVersion
		}
		return "sealed", nil
	case "publish":
		return "live", g.SwitchReviewedIndex(ctx, c.Library, old, next)
	case "withdraw":
		e := g.SwitchReviewedIndex(ctx, c.Library, next, nil)
		if errors.Is(e, ErrRetiredIncomplete) {
			return "retired_incomplete", nil
		}
		return "retired", e
	case "inspect":
		var phase string
		result := g.db.Raw("SELECT state FROM public.hb_index_generation WHERE library=? AND generation=? FOR SHARE", c.Library, next.KnowledgeID).Scan(&phase)
		if result.Error != nil {
			return "", result.Error
		}
		if result.RowsAffected == 0 {
			return "absent", nil
		}
		if phase != "sealed" && phase != "live" && phase != "retired" {
			return "", ErrReviewedVersion
		}
		var rows []pgVector
		if e := g.db.Select("chunk_id,encode(sha256(convert_to(content,'UTF8')),'hex') AS content,is_enabled,vector_dims(embedding) AS dimension").Where("knowledge_base_id=? AND knowledge_id=?", c.Library, next.KnowledgeID).Limit(len(next.Chunks) + 1).Find(&rows).Error; e != nil {
			return "", e
		}
		if phase == "retired" && len(rows) == 0 {
			return phase, nil
		}
		if phase == "retired" || len(rows) != len(next.Chunks) {
			return "", ErrReviewedVersion
		}
		for _, row := range rows {
			h, ok := next.Chunks[row.ChunkID]
			if !ok || row.Content != hex.EncodeToString(h[:]) || row.IsEnabled != (phase == "live") || row.Dimension != 2560 {
				return "", ErrReviewedVersion
			}
			delete(next.Chunks, row.ChunkID)
		}
		return phase, nil
	}
	return "", ErrReviewedVersion
}

func (g *pgRepository) searchReviewed(ctx context.Context, c Command) (string, error) {
	q := c.Query
	if q == nil || c.Current == nil || c.Previous != nil || len(c.Parts) != 0 || q.TopK < 1 || q.TopK > 200 || len(q.Embedding) != 2560 || strings.TrimSpace(q.Text) == "" || len(q.Text) > 16384 || strings.ContainsRune(q.Text, 0) {
		return "", ErrReviewedVersion
	}
	// inspect holds the generation row FOR SHARE through both retrievals.
	state, err := g.command(ctx, Command{Library: c.Library, Operation: "inspect", Current: c.Current})
	if err != nil {
		return "", err
	}
	if state != "live" {
		return "", ErrReviewedVersion
	}
	id := generation(c.Library, c.Current)
	scoped := &pgRepository{db: g.db, reviewedID: id}
	params := types.RetrieveParams{Query: q.Text, Embedding: q.Embedding, TopK: q.TopK, KnowledgeBaseIDs: []string{c.Library}, KnowledgeIDs: []string{id}}
	numbers := make(map[string]int, len(c.Current.Hashes))
	for i := range c.Current.Hashes {
		numbers[fmt.Sprintf("%s.%d", id, i+1)] = i + 1
	}
	result := Hits{Keywords: []int{}, Vector: []int{}}
	for i, fetch := range []func(context.Context, types.RetrieveParams) ([]*types.RetrieveResult, error){scoped.KeywordsRetrieve, scoped.VectorRetrieve} {
		groups, e := fetch(ctx, params)
		if e != nil {
			return "", e
		}
		dst := &result.Keywords
		if i == 1 {
			dst = &result.Vector
		}
		seen := map[int]bool{}
		for _, group := range groups {
			if group == nil || group.Error != nil {
				return "", ErrReviewedVersion
			}
			for _, hit := range group.Results {
				if hit == nil || hit.KnowledgeID != id || hit.KnowledgeBaseID != c.Library {
					return "", ErrReviewedVersion
				}
				n := numbers[hit.ChunkID]
				if n == 0 || seen[n] || len(*dst) >= q.TopK || fmt.Sprintf("%x", sha256.Sum256([]byte(hit.Content))) != c.Current.Hashes[n-1] {
					return "", ErrReviewedVersion
				}
				seen[n] = true
				*dst = append(*dst, n)
			}
		}
	}
	raw, e := json.Marshal(result)
	return string(raw), e
}
