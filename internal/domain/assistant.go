package domain

import "time"

// AssistantThread is one site-wide assistant conversation. Global threads are
// not tied to an engagement; context is an advisory, whitelisted JSON map.
//
// This file intentionally starts with the two types required by the agents
// package so the global-assistant agent work can compile before the rest of
// the schema/domain task is merged. The full domain validation, constants and
// action payload types belong here as well.
type AssistantThread struct {
	ID          string
	Title       string
	ContextJSON string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// AssistantMessage is one persisted operator or assistant chat message. Only
// operator/assistant roles are persisted; tool rows stay in the transient
// model conversation and are never stored.
type AssistantMessage struct {
	ID            string
	ThreadID      string
	Role          string
	ContentJSON   string
	ContextJSON   string
	UsageRecordID string
	CreatedAt     time.Time
}
