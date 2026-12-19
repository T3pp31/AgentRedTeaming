package config_test

import (
	"testing"

	"github.com/T3pp31/AgentRedTeaming/internal/config"
)

func TestAttackMapEndpointLimitConfig(t *testing.T) {
	c, err := config.Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.UI.AttackMapMaxEndpoints != 200 {
		t.Errorf("default attack_map_max_endpoints: %d", c.UI.AttackMapMaxEndpoints)
	}
	c, err = config.Parse([]byte("ui: {attack_map_max_endpoints: 50}"))
	if err != nil {
		t.Fatal(err)
	}
	if c.UI.AttackMapMaxEndpoints != 50 {
		t.Errorf("configured attack_map_max_endpoints: %d", c.UI.AttackMapMaxEndpoints)
	}
	for _, y := range []string{
		"ui: {attack_map_max_endpoints: 0}",
		"ui: {attack_map_max_endpoints: 2001}",
	} {
		if _, err := config.Parse([]byte(y)); err == nil {
			t.Errorf("%q must be rejected", y)
		}
	}
}
