// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rules

import (
	"strings"
	"testing"

	tpb "github.com/google/tsunami-security-scanner-plugins/templated/templateddetector/proto/templated_plugin_go_proto"
)

func TestPluginActionChecks_Expectations(t *testing.T) {
	tests := []struct {
		name           string
		plugin         *tpb.TemplatedPlugin
		wantRuleID     string
		wantResultLen  int
		wantBlocking   bool
		wantReasonText string
	}{
		{
			name: "when_expect_all_uses_valid_contains_returns_no_findings",
			plugin: tpb.TemplatedPlugin_builder{
				Actions: []*tpb.PluginAction{
					tpb.PluginAction_builder{
						Name: "check",
						HttpRequest: tpb.HttpAction_builder{
							Method: tpb.HttpAction_GET,
							Uri:    []string{"/"},
							Response: tpb.HttpAction_HttpResponse_builder{
								ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
									Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
										tpb.HttpAction_HttpResponse_Expectation_builder{
											Body:     &tpb.HttpAction_HttpResponse_Body{},
											Contains: "ok",
										}.Build(),
									},
								}.Build(),
							}.Build(),
						}.Build(),
					}.Build(),
				},
				Workflows: []*tpb.PluginWorkflow{
					tpb.PluginWorkflow_builder{Actions: []string{"check"}}.Build(),
				},
			}.Build(),
			wantResultLen: 0,
		},
		{
			name: "when_expect_all_uses_valid_regexp_returns_no_findings",
			plugin: tpb.TemplatedPlugin_builder{
				Actions: []*tpb.PluginAction{
					tpb.PluginAction_builder{
						Name: "check",
						HttpRequest: tpb.HttpAction_builder{
							Method: tpb.HttpAction_GET,
							Uri:    []string{"/"},
							Response: tpb.HttpAction_HttpResponse_builder{
								ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
									Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
										tpb.HttpAction_HttpResponse_Expectation_builder{
											Body:   &tpb.HttpAction_HttpResponse_Body{},
											Regexp: `"success"\s*:\s*true`,
										}.Build(),
									},
								}.Build(),
							}.Build(),
						}.Build(),
					}.Build(),
				},
				Workflows: []*tpb.PluginWorkflow{
					tpb.PluginWorkflow_builder{Actions: []string{"check"}}.Build(),
				},
			}.Build(),
			wantResultLen: 0,
		},
		{
			name: "when_expect_any_uses_variable_in_valid_regexp_returns_no_findings",
			plugin: tpb.TemplatedPlugin_builder{
				Actions: []*tpb.PluginAction{
					tpb.PluginAction_builder{
						Name: "check",
						HttpRequest: tpb.HttpAction_builder{
							Method: tpb.HttpAction_GET,
							Uri:    []string{"/"},
							Response: tpb.HttpAction_HttpResponse_builder{
								ExpectAny: tpb.HttpAction_HttpResponse_ExpectAny_builder{
									Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
										tpb.HttpAction_HttpResponse_Expectation_builder{
											Body:   &tpb.HttpAction_HttpResponse_Body{},
											Regexp: "{{ dynamic_pattern }}",
										}.Build(),
									},
								}.Build(),
							}.Build(),
						}.Build(),
					}.Build(),
				},
				Workflows: []*tpb.PluginWorkflow{
					tpb.PluginWorkflow_builder{Actions: []string{"check"}}.Build(),
				},
			}.Build(),
			wantResultLen: 0,
		},
		{
			name: "when_expect_all_sets_both_contains_and_regexp_returns_blocking_finding",
			plugin: tpb.TemplatedPlugin_builder{
				Actions: []*tpb.PluginAction{
					tpb.PluginAction_builder{
						Name: "check",
						HttpRequest: tpb.HttpAction_builder{
							Method: tpb.HttpAction_GET,
							Uri:    []string{"/"},
							Response: tpb.HttpAction_HttpResponse_builder{
								ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
									Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
										tpb.HttpAction_HttpResponse_Expectation_builder{
											Body:     &tpb.HttpAction_HttpResponse_Body{},
											Contains: "foo",
											Regexp:   "bar",
										}.Build(),
									},
								}.Build(),
							}.Build(),
						}.Build(),
					}.Build(),
				},
				Workflows: []*tpb.PluginWorkflow{
					tpb.PluginWorkflow_builder{Actions: []string{"check"}}.Build(),
				},
			}.Build(),
			wantResultLen:  1,
			wantRuleID:     "plugin-expectation-conflicting-matchers",
			wantBlocking:   true,
			wantReasonText: "both `contains` and `regexp`",
		},
		{
			name: "when_expect_any_has_invalid_regexp_returns_blocking_finding",
			plugin: tpb.TemplatedPlugin_builder{
				Actions: []*tpb.PluginAction{
					tpb.PluginAction_builder{
						Name: "check",
						HttpRequest: tpb.HttpAction_builder{
							Method: tpb.HttpAction_GET,
							Uri:    []string{"/"},
							Response: tpb.HttpAction_HttpResponse_builder{
								ExpectAny: tpb.HttpAction_HttpResponse_ExpectAny_builder{
									Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
										tpb.HttpAction_HttpResponse_Expectation_builder{
											Header: tpb.HttpAction_HttpResponse_Header_builder{Name: "Server"}.Build(),
											Regexp: "([a-z]+",
										}.Build(),
									},
								}.Build(),
							}.Build(),
						}.Build(),
					}.Build(),
				},
				Workflows: []*tpb.PluginWorkflow{
					tpb.PluginWorkflow_builder{Actions: []string{"check"}}.Build(),
				},
			}.Build(),
			wantResultLen:  1,
			wantRuleID:     "plugin-expectation-invalid-regexp",
			wantBlocking:   true,
			wantReasonText: "invalid expectation regexp",
		},
		{
			name: "when_expect_any_has_invalid_regexp_with_variable_returns_blocking_finding",
			plugin: tpb.TemplatedPlugin_builder{
				Actions: []*tpb.PluginAction{
					tpb.PluginAction_builder{
						Name: "check",
						HttpRequest: tpb.HttpAction_builder{
							Method: tpb.HttpAction_GET,
							Uri:    []string{"/"},
							Response: tpb.HttpAction_HttpResponse_builder{
								ExpectAny: tpb.HttpAction_HttpResponse_ExpectAny_builder{
									Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
										tpb.HttpAction_HttpResponse_Expectation_builder{
											Body:   &tpb.HttpAction_HttpResponse_Body{},
											Regexp: `"{{ key }}"\s*:\s*([0-9]+`,
										}.Build(),
									},
								}.Build(),
							}.Build(),
						}.Build(),
					}.Build(),
				},
				Workflows: []*tpb.PluginWorkflow{
					tpb.PluginWorkflow_builder{Actions: []string{"check"}}.Build(),
				},
			}.Build(),
			wantResultLen:  1,
			wantRuleID:     "plugin-expectation-invalid-regexp",
			wantBlocking:   true,
			wantReasonText: "invalid expectation regexp",
		},
	}

	rule := &PluginActionChecks{}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			results, err := rule.Check("plugin.textproto", tc.plugin, "", nil)
			if err != nil {
				t.Fatalf("Check() returned unexpected error: %v", err)
			}
			if len(results) != tc.wantResultLen {
				t.Fatalf("len(Check()) = %d, want %d (results=%+v)", len(results), tc.wantResultLen, results)
			}
			if tc.wantResultLen == 0 {
				return
			}
			got := results[0]
			if got.identifier != tc.wantRuleID {
				t.Errorf("result.identifier = %q, want %q", got.identifier, tc.wantRuleID)
			}
			if got.Blocking() != tc.wantBlocking {
				t.Errorf("result.Blocking() = %v, want %v", got.Blocking(), tc.wantBlocking)
			}
			if !strings.Contains(got.reason, tc.wantReasonText) {
				t.Errorf("result.reason = %q, want substring %q", got.reason, tc.wantReasonText)
			}
		})
	}
}
