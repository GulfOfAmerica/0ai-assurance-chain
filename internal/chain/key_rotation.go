package chain

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// TxRotateValidatorKey rotates an active validator's Ed25519 consensus public key
// with dual-signature proof of possession of both the old and new private keys.
const TxRotateValidatorKey = "rotate_validator_key"

// RotateValidatorKeyPayload is the transaction payload for TxRotateValidatorKey.
type RotateValidatorKeyPayload struct {
	NewPubKey   string `json:"new_pub_key"`
	NewKeyProof string `json:"new_key_proof"`
	Reason      string `json:"reason,omitempty"`
}

// ValidatorKeyRotationRecord audits a completed on-chain validator consensus key rotation.
type ValidatorKeyRotationRecord struct {
	Validator string `json:"validator"`
	OldPubKey string `json:"old_pub_key"`
	NewPubKey string `json:"new_pub_key"`
	Height    uint64 `json:"height"`
	TxHash    string `json:"tx_hash"`
	Reason    string `json:"reason,omitempty"`
}

// ValidatorKeyRotationProofMessage returns the domain-separated message that the new
// consensus private key must sign to prove possession during a live key rotation.
func ValidatorKeyRotationProofMessage(chainID, validatorAddr, oldPubKey, newPubKey string, nonce uint64) []byte {
	return []byte(fmt.Sprintf("0ai:validator-key-rotation:v1|%s|%s|%s|%s|%d",
		strings.TrimSpace(chainID),
		strings.TrimSpace(validatorAddr),
		strings.ToLower(strings.TrimSpace(oldPubKey)),
		strings.ToLower(strings.TrimSpace(newPubKey)),
		nonce,
	))
}

// SignValidatorKeyRotationProof signs the dual-signature proof-of-possession message with newKey.
func SignValidatorKeyRotationProof(chainID, validatorAddr, oldPubKey string, newKey KeyPair, nonce uint64) (string, error) {
	msg := ValidatorKeyRotationProofMessage(chainID, validatorAddr, oldPubKey, newKey.PubKeyHex(), nonce)
	return SignBytes(newKey.PrivateKey, msg)
}

func (s *ChainState) findValidatorByAddress(addr string) *Validator {
	for _, v := range s.Validators {
		if v != nil && v.Address == addr {
			return v
		}
	}
	return nil
}

func (s *ChainState) applyRotateValidatorKey(tx Transaction, sender *Account, blockHeight uint64) error {
	val := s.findValidatorByAddress(tx.From)
	if val == nil {
		return fmt.Errorf("sender %s is not a registered validator", tx.From)
	}
	if val.Jailed {
		return fmt.Errorf("jailed validator %s cannot rotate consensus key", val.Address)
	}
	if !strings.EqualFold(tx.PubKey, val.PubKey) {
		return fmt.Errorf("rotate_validator_key must be signed by validator %s current active consensus key", val.Address)
	}

	var p RotateValidatorKeyPayload
	if err := json.Unmarshal(tx.Payload, &p); err != nil {
		return fmt.Errorf("decode rotate_validator_key payload: %w", err)
	}
	newPubKey := strings.ToLower(strings.TrimSpace(p.NewPubKey))
	if _, err := ParsePubKeyHex(newPubKey); err != nil {
		return fmt.Errorf("invalid new_pub_key: %w", err)
	}
	if strings.EqualFold(newPubKey, val.PubKey) {
		return errors.New("new_pub_key must differ from current validator public key")
	}
	for _, other := range s.Validators {
		if other != nil && strings.EqualFold(other.PubKey, newPubKey) {
			return fmt.Errorf("new_pub_key is already in use by validator %s", other.ID)
		}
	}

	proofHex := strings.TrimSpace(p.NewKeyProof)
	proofBytes, err := hex.DecodeString(proofHex)
	if err != nil || len(proofBytes) != ed25519.SignatureSize {
		return errors.New("invalid new_key_proof: expected 128-char hex Ed25519 signature")
	}
	msg := ValidatorKeyRotationProofMessage(s.ChainID, val.Address, val.PubKey, newPubKey, tx.Nonce)
	if err := VerifyBytes(newPubKey, msg, proofHex); err != nil {
		return fmt.Errorf("new_key_proof verification failed: %w", err)
	}

	sender.Balance -= tx.Fee
	oldPub := strings.ToLower(val.PubKey)
	val.PubKey = newPubKey
	s.ValidatorKeyRotations = append(s.ValidatorKeyRotations, ValidatorKeyRotationRecord{
		Validator: val.Address,
		OldPubKey: oldPub,
		NewPubKey: newPubKey,
		Height:    blockHeight,
		TxHash:    tx.Hash,
		Reason:    strings.TrimSpace(p.Reason),
	})
	return nil
}

func (n *Node) registerKeyRotationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/validators/key-rotations", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		st := n.StateSnapshot()
		rotations := st.ValidatorKeyRotations
		if rotations == nil {
			rotations = []ValidatorKeyRotationRecord{}
		}
		writeRPCJSON(w, http.StatusOK, map[string]any{
			"rotations": rotations,
		})
	})
}
