// Package check validates dependencies at assembly time only.
package check

import (
	"errors"
	"reflect"
)

// Nil also detects an interface holding a nil pointer or function.
func Nil(v any) bool {
	if v == nil {
		return true
	}
	x := reflect.ValueOf(v)
	switch x.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return x.IsNil()
	}
	return false
}

// Host checks the dependencies required by both reference integrations.
func Host(store, login, status, policy any) error {
	for _, d := range []struct {
		name  string
		value any
	}{{"Store", store}, {"Login", login}, {"Status", status}, {"Policy", policy}} {
		if Nil(d.value) {
			return errors.New("authxly: missing " + d.name)
		}
	}
	return nil
}
