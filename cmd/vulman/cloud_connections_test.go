package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2/google"
	"vulman/internal/apperror"
	"vulman/internal/cloudconnection"
	"vulman/internal/infrastructure"
)

func cloudTestProject() infrastructure.Project {
	return infrastructure.Project{Name: "GCP project", Provider: "gcp", CloudProject: "example-project", Sources: []string{"audit"}, LookbackDays: 7, MaxEvents: 1000, MaxMiB: 4, MaxMinutes: 1}
}

func cloudTestDesktop(t *testing.T) *Desktop {
	t.Helper()
	d := &Desktop{store: newTestStore(t)}
	d.applicationOAuthClient = func() ([]byte, error) {
		return nil, apperror.New("cloud_oauth_setup_required", "Google sign-in setup is required.")
	}
	t.Cleanup(func() {
		if d.infra != nil {
			_ = d.infra.Close()
		}
	})
	return d
}

func TestApplicationOAuthClientStartsBrowserWithoutPerProjectImport(t *testing.T) {
	d := cloudTestDesktop(t)
	clientID := rand.Text() + ".apps.googleusercontent.com"
	clientSecret := rand.Text()
	client, _ := json.Marshal(map[string]any{"installed": map[string]string{"client_id": clientID, "client_secret": clientSecret, "auth_uri": google.Endpoint.AuthURL, "token_uri": google.Endpoint.TokenURL}})
	d.applicationOAuthClient = func() ([]byte, error) { return client, nil }
	summary, err := d.BeginCloudConnection("")
	if err != nil || !summary.OAuthConfigured || summary.CustomOAuthConfigured || summary.OAuthSource != "application" {
		t.Fatal("application sign-in was unavailable without a per-project import")
	}
	public, _ := json.Marshal(summary)
	if strings.Contains(string(public), clientSecret) || strings.Contains(string(public), clientID) {
		t.Fatal("application OAuth metadata leaked to the interface")
	}
	input := cloudTestInput(summary.DraftID, "", summary.Version)
	input.Mode = "browser"
	opened := false
	d.openBrowser = func(address string) error {
		parsed, err := url.Parse(address)
		if err != nil || parsed.Host != "accounts.google.com" || parsed.Query().Get("client_id") != clientID || parsed.Query().Get("code_challenge_method") != "S256" || parsed.Query().Get("client_secret") != "" {
			t.Fatal("Google sign-in did not use the application client with PKCE")
		}
		opened = true
		d.CancelCloudSetup(input.DraftID)
		return nil
	}
	if _, err := d.SignInGCP(input); apperror.Public(err).Code != "cloud_login_cancelled" || !opened {
		t.Fatal("browser authorization did not start and cancel safely")
	}
	if d.cloudCancel != nil || len(d.cloudDrafts[input.DraftID].Record.CredentialJSON) > 0 || len(d.cloudDrafts[input.DraftID].Record.OAuthClient) > 0 {
		t.Fatal("cancelled application sign-in retained account data or a running operation")
	}
	state, err := d.infraStore.Snapshot("", "")
	if err != nil || len(state.Projects) != 0 {
		t.Fatal("sign-in without Save project created a registration")
	}

	custom := cloudconnection.Default("gcp")
	custom.OAuthClient = []byte("invalid custom client")
	if _, _, err := d.cloudOAuthClient(custom); err == nil {
		t.Fatal("invalid explicit OAuth client silently used the application's client")
	}
}

func TestMissingApplicationOAuthClientDoesNotOpenBrowserOrLeaveSetupBusy(t *testing.T) {
	d := cloudTestDesktop(t)
	summary, err := d.BeginCloudConnection("")
	if err != nil {
		t.Fatal(err)
	}
	input := cloudTestInput(summary.DraftID, "", summary.Version)
	input.Mode = "browser"
	d.openBrowser = func(string) error { t.Fatal("browser opened without a registered OAuth client"); return nil }
	if _, err := d.SignInGCP(input); apperror.Public(err).Code != "cloud_oauth_setup_required" || d.cloudCancel != nil {
		t.Fatal("unconfigured sign-in did not report setup or release its operation")
	}
}

func TestCancelSignInAcknowledgesDraftAndAllowsImmediateRetry(t *testing.T) {
	d := cloudTestDesktop(t)
	client, _ := json.Marshal(map[string]any{"installed": map[string]string{"client_id": rand.Text() + ".apps.googleusercontent.com", "client_secret": rand.Text(), "auth_uri": google.Endpoint.AuthURL, "token_uri": google.Endpoint.TokenURL}})
	d.applicationOAuthClient = func() ([]byte, error) { return client, nil }
	summary, err := d.BeginCloudConnection("")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := cloudTestJSON(t)
	d.cloudDrafts[summary.DraftID].Record.CredentialJSON = data
	d.cloudDrafts[summary.DraftID].Record.Mode = "browser"
	input := cloudTestInput(summary.DraftID, "", summary.Version)
	input.Mode = "browser"
	opened := make(chan struct{}, 2)
	d.openBrowser = func(string) error { opened <- struct{}{}; return nil }
	start := func() <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := d.SignInGCP(input)
			done <- err
		}()
		select {
		case <-opened:
		case <-time.After(2 * time.Second):
			t.Fatal("sign-in did not open")
		}
		return done
	}
	first := start()
	ack := d.CancelCloudSetup(input.DraftID)
	if ack.DraftID != input.DraftID || ack.Version != input.Version || !ack.Configured || ack.Mode != "browser" {
		t.Fatal("cancellation did not acknowledge the unchanged credential draft")
	}
	second := start()
	select {
	case err := <-first:
		if apperror.Public(err).Code != "cloud_login_cancelled" {
			t.Fatal("cancelled first attempt returned an unexpected error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled attempt did not release its callback")
	}
	d.mu.RLock()
	active := d.cloudCancel != nil && d.cloudOperationDraft == input.DraftID
	d.mu.RUnlock()
	if !active {
		t.Fatal("the old attempt cancelled the new sign-in")
	}
	d.CancelCloudSetup(input.DraftID)
	select {
	case err := <-second:
		if apperror.Public(err).Code != "cloud_login_cancelled" {
			t.Fatal("second attempt did not cancel safely")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second attempt did not stop")
	}
	if string(d.cloudDrafts[input.DraftID].Record.CredentialJSON) != string(data) {
		t.Fatal("abandoned browser attempts changed the credentials")
	}
}

func cloudTestInput(summaryID, projectID, version string) CloudConnectionInput {
	return CloudConnectionInput{Provider: "gcp", DraftID: summaryID, ProjectID: projectID, Mode: "imported", Project: "example-project", Version: version}
}

func cloudTestJSON(t *testing.T) ([]byte, string) {
	t.Helper()
	secret := rand.Text()
	data, _ := json.Marshal(map[string]string{"type": "authorized_user", "client_id": "ui-local-client", "client_secret": rand.Text(), "refresh_token": secret})
	return data, secret
}

func TestUnselectedAuthenticationSurvivesSaveAndDoesNotUseRetainedCredentials(t *testing.T) {
	d := cloudTestDesktop(t)
	draft, err := d.BeginCloudConnection("")
	if err != nil || draft.Mode != "" {
		t.Fatal("new project automatically selected an authentication method")
	}
	input := cloudTestInput(draft.DraftID, "", draft.Version)
	input.Mode = ""
	project, err := d.SaveInfrastructureProjectWithConnection("", cloudTestProject(), input)
	if err != nil {
		t.Fatal("project without a selected method could not be saved", err)
	}
	draft, err = d.BeginCloudConnection(project.ID)
	if err != nil || draft.Mode != "" {
		t.Fatal("saved project did not retain its unselected method")
	}

	data, _ := cloudTestJSON(t)
	d.cloudDrafts[draft.DraftID].Record.CredentialJSON = data
	input = cloudTestInput(draft.DraftID, project.ID, draft.Version)
	project, err = d.SaveInfrastructureProjectWithConnection(project.ID, project, input)
	if err != nil {
		t.Fatal(err)
	}
	draft, err = d.BeginCloudConnection(project.ID)
	if err != nil || draft.Mode != "imported" || !draft.Configured {
		t.Fatal("configured method was not preserved")
	}
	input = cloudTestInput(draft.DraftID, project.ID, draft.Version)
	input.Mode = ""
	if _, err := d.SaveInfrastructureProjectWithConnection(project.ID, project, input); err != nil {
		t.Fatal("returning to the placeholder could not be saved", err)
	}
	stored, _, err := d.infraStore.CloudConnection(project.ID)
	if err != nil || stored.Mode != "" || string(stored.CredentialJSON) != string(data) {
		t.Fatal("unselecting the method discarded saved credentials or selected a fallback")
	}
	if _, err := infrastructure.NewProjectGCPReader(context.Background(), stored); apperror.Public(err).Code != "cloud_credentials_missing" {
		t.Fatal("unselected method authenticated with retained credentials")
	}
	reopened, err := d.BeginCloudConnection(project.ID)
	if err != nil || reopened.Mode != "" {
		t.Fatal("reopening an unselected connection chose a method")
	}
}

func TestProjectCredentialImportOnlyCommitsWithSaveProject(t *testing.T) {
	d := cloudTestDesktop(t)
	summary, err := d.BeginCloudConnection("")
	if err != nil {
		t.Fatal(err)
	}
	input := cloudTestInput(summary.DraftID, "", summary.Version)
	data, secret := cloudTestJSON(t)
	path := filepath.Join(t.TempDir(), "adc.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	d.chooseJSONFile = func(string) (string, error) { return path, nil }
	staged, err := d.ImportCloudJSON(input, "credential")
	if err != nil || !staged.Configured || staged.Mode != "imported" {
		t.Fatalf("native import failed: %+v %v", staged, err)
	}
	public, _ := json.Marshal(staged)
	if strings.Contains(string(public), secret) || strings.Contains(string(public), "refresh_token") {
		t.Fatal("secret returned to WebView")
	}
	state, err := d.infraStore.Snapshot("", "")
	if err != nil || len(state.Projects) != 0 {
		t.Fatal("opening/importing a draft created a project")
	}
	if _, err := d.SaveCloudConnection(input); apperror.Public(err).Code != "cloud_connection_changed" {
		t.Fatal("stale draft overwrote credentials")
	}
	input.Version, input.Mode = staged.Version, staged.Mode
	invalid := cloudTestProject()
	invalid.Name = ""
	if _, err := d.SaveInfrastructureProjectWithConnection("", invalid, input); err == nil {
		t.Fatal("invalid project accepted")
	}
	if state, _ := d.infraStore.Snapshot("", ""); len(state.Projects) != 0 || d.cloudDrafts[input.DraftID] == nil {
		t.Fatal("failed project validation partially saved or discarded a connection")
	}
	project, err := d.SaveInfrastructureProjectWithConnection("", cloudTestProject(), input)
	if err != nil {
		t.Fatal(err)
	}
	stored, _, err := d.infraStore.CloudConnection(project.ID)
	if err != nil || string(stored.CredentialJSON) != string(data) || stored.Owner != project.ID {
		t.Fatal("project and credential did not commit together")
	}
	if d.cloudDrafts[input.DraftID] != nil {
		t.Fatal("saved draft retained secret state")
	}
	software, err := d.State()
	if err != nil {
		t.Fatal(err)
	}
	public, _ = json.Marshal(software)
	if strings.Contains(string(public), secret) {
		t.Fatal("secret leaked in workspace polling")
	}
	edit, err := d.BeginCloudConnection(project.ID)
	if err != nil {
		t.Fatal(err)
	}
	input = cloudTestInput(edit.DraftID, project.ID, edit.Version)
	input.Mode = "imported"
	cleared, err := d.ClearCloudCredentials(input)
	if err != nil {
		t.Fatal(err)
	}
	original, _, _ := d.infraStore.CloudConnection(project.ID)
	if string(original.CredentialJSON) != string(data) {
		t.Fatal("clearing the draft changed saved credentials")
	}
	d.DiscardCloudConnection(cleared.DraftID)
	original, _, _ = d.infraStore.CloudConnection(project.ID)
	if string(original.CredentialJSON) != string(data) {
		t.Fatal("cancelling an edit removed credentials")
	}

	edit, err = d.BeginCloudConnection(project.ID)
	if err != nil {
		t.Fatal(err)
	}
	input = cloudTestInput(edit.DraftID, project.ID, edit.Version)
	cleared, err = d.ClearCloudCredentials(input)
	if err != nil {
		t.Fatal(err)
	}
	input.Version, input.Mode = cleared.Version, cleared.Mode
	if _, err := d.SaveInfrastructureProjectWithConnection(project.ID, project, input); err != nil {
		t.Fatal("cleared credentials could not be committed")
	}
	original, _, _ = d.infraStore.CloudConnection(project.ID)
	if original.Mode != "" || len(original.CredentialJSON) != 0 || len(original.OAuthClient) != 0 {
		t.Fatal("clearing credentials retained auth data or enabled implicit authentication")
	}
	public, _ = json.Marshal(cleared)
	if strings.Contains(string(public), "detected_") || cleared.Configured {
		t.Fatal("cleared connection returned detected credential metadata")
	}
}

func TestProjectConnectionDraftsRejectCrossProjectAndLateFileSelections(t *testing.T) {
	d := cloudTestDesktop(t)
	a, err := d.SaveInfrastructureProject("", cloudTestProject())
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.SaveInfrastructureProject("", cloudTestProject())
	if err != nil {
		t.Fatal(err)
	}
	draft, err := d.BeginCloudConnection(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	input := cloudTestInput(draft.DraftID, b.ID, draft.Version)
	if _, err := d.ClearCloudCredentials(input); apperror.Public(err).Code != "cloud_connection_changed" {
		t.Fatal("a project used another project's draft")
	}
	input.ProjectID = a.ID
	data, _ := cloudTestJSON(t)
	path := filepath.Join(t.TempDir(), "adc.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	d.chooseJSONFile = func(string) (string, error) { d.DiscardCloudConnection(draft.DraftID); return path, nil }
	if _, err := d.ImportCloudJSON(input, "credential"); apperror.Public(err).Code != "cloud_connection_changed" {
		t.Fatal("late file selection resurrected a cancelled draft")
	}
	saved, _, _ := d.infraStore.CloudConnection(a.ID)
	if len(saved.CredentialJSON) != 0 {
		t.Fatal("cancelled file selection changed project credentials")
	}
	draft, err = d.BeginCloudConnection(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteInfrastructureProject(a.ID, a.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CloudConnectionState(draft.DraftID); apperror.Public(err).Code != "cloud_connection_changed" {
		t.Fatal("deleted project retained an editable credential draft")
	}
	if _, _, err := d.infraStore.CloudConnection(a.ID); err == nil {
		t.Fatal("deleted project's credential record survived")
	}
}

func TestOAuthPreparationAndCancellationKeepProjectCredentials(t *testing.T) {
	d := cloudTestDesktop(t)
	draft, err := d.BeginCloudConnection("")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := cloudTestJSON(t)
	input := cloudTestInput(draft.DraftID, "", draft.Version)
	d.cloudDrafts[draft.DraftID].Record.CredentialJSON = data
	d.cloudDrafts[draft.DraftID].Record.Mode = "imported"
	input.Mode = "imported"
	project, err := d.SaveInfrastructureProjectWithConnection("", cloudTestProject(), input)
	if err != nil {
		t.Fatal(err)
	}
	draft, err = d.BeginCloudConnection(project.ID)
	if err != nil {
		t.Fatal(err)
	}
	oauth, _ := json.Marshal(map[string]any{"installed": map[string]string{"client_id": rand.Text() + ".apps.googleusercontent.com", "client_secret": rand.Text(), "auth_uri": google.Endpoint.AuthURL, "token_uri": google.Endpoint.TokenURL}})
	path := filepath.Join(t.TempDir(), "oauth.json")
	if err := os.WriteFile(path, oauth, 0600); err != nil {
		t.Fatal(err)
	}
	d.chooseJSONFile = func(string) (string, error) { return path, nil }
	input = cloudTestInput(draft.DraftID, project.ID, draft.Version)
	input.Mode = "browser"
	staged, err := d.ImportCloudJSON(input, "oauth_client")
	if err != nil || !staged.OAuthConfigured {
		t.Fatal("OAuth client not staged")
	}
	saved, _, _ := d.infraStore.CloudConnection(project.ID)
	if len(saved.OAuthClient) != 0 {
		t.Fatal("OAuth preparation wrote before Save project")
	}
	input.Version = staged.Version
	d.openBrowser = func(string) error { d.CancelCloudSetup(input.DraftID); return nil }
	if _, err := d.SignInGCP(input); apperror.Public(err).Code != "cloud_login_cancelled" {
		t.Fatal("cancelled sign-in did not stop")
	}
	saved, _, _ = d.infraStore.CloudConnection(project.ID)
	if string(saved.CredentialJSON) != string(data) || saved.Mode != "imported" {
		t.Fatal("cancelled sign-in replaced saved project credentials")
	}
	saved.CredentialJSON = nil
	if _, err := infrastructure.NewProjectGCPReader(context.Background(), saved); apperror.Public(err).Code != "cloud_credentials_missing" {
		t.Fatal("missing explicit credential fell back to ambient ADC")
	}
}

func TestPreviousConnectionWithNoProjectsRequiresExplicitRecovery(t *testing.T) {
	d := cloudTestDesktop(t)
	legacy, _ := d.store.CloudConnection("gcp")
	data, _ := cloudTestJSON(t)
	legacy.Mode, legacy.CredentialJSON = "imported", data
	if _, err := d.store.SaveCloudConnection(legacy, 0); err != nil {
		t.Fatal(err)
	}
	draft, err := d.BeginCloudConnection("")
	if err != nil {
		t.Fatal(err)
	}
	if !draft.LegacyAvailable || draft.Mode != "" {
		t.Fatal("new project silently inherited workspace-wide authentication")
	}
	input := cloudTestInput(draft.DraftID, "", draft.Version)
	recovered, err := d.UseLegacyCloudConnection(input)
	if err != nil || recovered.Mode != "imported" {
		t.Fatal("previous credentials not recoverable")
	}
	input.Mode, input.Version = recovered.Mode, recovered.Version
	project, err := d.SaveInfrastructureProjectWithConnection("", cloudTestProject(), input)
	if err != nil {
		t.Fatal(err)
	}
	saved, _, _ := d.infraStore.CloudConnection(project.ID)
	if string(saved.CredentialJSON) != string(data) {
		t.Fatal("recovered credential was not saved for its project")
	}
	next, err := d.BeginCloudConnection("")
	if err != nil || next.Mode != "" {
		t.Fatal("another new project inherited recovered credentials")
	}
}
