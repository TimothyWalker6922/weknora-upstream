package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Tencent/WeKnora/internal/types"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ReviewedVersion is supplied only by the authorized publication coordinator.
// KnowledgeID denotes a single immutable index generation, not a library.
// This repository never grants permission or accepts user-supplied filters.
type ReviewedVersion struct {
	KnowledgeID string
	Chunks      map[string][32]byte
}

var generationID = regexp.MustCompile("^hb[.][0-9a-f]{40}$")
var ErrRetiredIncomplete = errors.New("retired inconsistent generation; verify archive")
var ErrReviewedVersion = errors.New("reviewed index version mismatch")

// SwitchReviewedIndex atomically exchanges a complete enabled generation for
// its disabled successor. A nil predecessor means first activation. A nil
// successor withdraws the predecessor. Retired search rows are removed so a
// delayed activation cannot restore them. The archive is owned separately.
// If a reply is lost the caller must reconcile; this is not an upsert.
func (g *pgRepository) SwitchReviewedIndex(ctx context.Context, library string, old, next *ReviewedVersion) error {
	if strings.TrimSpace(library) == "" || len(library) > 64 || old == nil && next == nil || old != nil && next != nil && old.KnowledgeID == next.KnowledgeID {
		return ErrReviewedVersion
	}
	versions := make([]string, 0, 2)
	expected := map[string]*ReviewedVersion{}
	for _, v := range []*ReviewedVersion{old, next} {
		if v == nil {
			continue
		}
		if !generationID.MatchString(v.KnowledgeID) || next != nil && (len(v.Chunks) == 0 || len(v.Chunks) > 65536) {
			return ErrReviewedVersion
		}
		versions = append(versions, v.KnowledgeID)
		expected[v.KnowledgeID] = v
	}
	incomplete := false
	err := g.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		transition := func(v *ReviewedVersion, from, to string) error {
			result := tx.Exec("UPDATE public.hb_index_generation SET state=? WHERE library=? AND generation=? AND state=?", to, library, v.KnowledgeID, from)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				return ErrReviewedVersion
			}
			return nil
		}
		if old != nil {
			if next == nil {
				// Withdrawal has priority over completeness. Serialize with all writers
				// and leave a tombstone even when a revoked job has not staged its first row.
				if e := tx.Exec("INSERT INTO public.hb_index_generation VALUES (?,?,'retiring') ON CONFLICT DO NOTHING", library, old.KnowledgeID).Error; e != nil {
					return e
				}
				res := tx.Exec("UPDATE public.hb_index_generation SET state='retiring' WHERE library=? AND generation=?", library, old.KnowledgeID)
				if res.Error != nil {
					return res.Error
				}
				if res.RowsAffected != 1 {
					return ErrReviewedVersion
				}
			} else if e := transition(old, "live", "retiring"); e != nil {
				return e
			}
		}
		if next != nil {
			if e := transition(next, "building", "activating"); e != nil {
				return e
			}
		}

		var rows []pgVector
		if e := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id,source_id,source_type,chunk_id,knowledge_id,encode(sha256(convert_to(content, 'UTF8')),'hex') AS content,CASE WHEN embedding IS NOT NULL AND vector_dims(embedding)=dimension THEN dimension ELSE 0 END AS dimension,is_enabled").
			Where("knowledge_base_id = ? AND knowledge_id IN ?", library, versions).Order("id").Limit(131073).Find(&rows).Error; e != nil {
			return e
		}
		seen := map[string]bool{}
		var remove, enable []uint
		for _, row := range rows {
			v := expected[row.KnowledgeID]
			if v == nil || row.SourceID != row.ChunkID || row.ChunkID == "" || row.SourceType != int(types.ChunkSourceType) || row.Dimension != 2560 || seen[row.ChunkID] || row.IsEnabled != (v == old) {
				if next == nil {
					incomplete = true
					continue
				}
				return ErrReviewedVersion
			}
			hash, ok := v.Chunks[row.ChunkID]
			if !ok || hex.EncodeToString(hash[:]) != row.Content {
				if next == nil {
					incomplete = true
					continue
				}
				return ErrReviewedVersion
			}
			seen[row.ChunkID] = true
			if v == old {
				remove = append(remove, row.ID)
			} else {
				enable = append(enable, row.ID)
			}
		}
		if next == nil {
			incomplete = incomplete || len(remove) != len(old.Chunks)
			result := tx.Where("knowledge_base_id = ? AND knowledge_id = ?", library, old.KnowledgeID).Delete(&pgVector{})
			if result.Error != nil {
				return result.Error
			}
			return transition(old, "retiring", "retired")
		}
		if old != nil && len(remove) != len(old.Chunks) || len(enable) != len(next.Chunks) {
			return ErrReviewedVersion
		}
		// Keep parameter counts bounded and require every affected row.
		for _, op := range []struct {
			ids      []uint
			activate bool
		}{{remove, false}, {enable, true}} {
			for start := 0; start < len(op.ids); start += 512 {
				batch := op.ids[start:min(start+512, len(op.ids))]
				query := tx.Model(&pgVector{}).Where("id IN ? AND knowledge_base_id = ? AND is_enabled = ?", batch, library, !op.activate)
				if op.activate {
					query = query.Update("is_enabled", true)
				} else {
					query = query.Delete(&pgVector{})
				}
				if query.Error != nil {
					return fmt.Errorf("switch index: %w", query.Error)
				}
				if query.RowsAffected != int64(len(batch)) {
					return ErrReviewedVersion
				}
			}
		}
		if old != nil {
			if e := transition(old, "retiring", "retired"); e != nil {
				return e
			}
		}
		return transition(next, "activating", "live")
	})
	if err == nil && incomplete {
		return ErrRetiredIncomplete
	}
	return err
}
