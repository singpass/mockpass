package config

import (
	"crypto/rand"
	"math/big"
)

const clientIDAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func NewClientID() string {
	alphabetSize := big.NewInt(int64(len(clientIDAlphabet)))
	id := make([]byte, clientIDLength)
	for i := range id {
		index, _ := rand.Int(rand.Reader, alphabetSize)
		id[i] = clientIDAlphabet[index.Int64()]
	}
	return string(id)
}
