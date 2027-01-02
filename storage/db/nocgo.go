//go:build !cgo

package db

func sqliteConflict(error) bool { return false }
