package nexus

// Version is this SDK's release. Every request to Nexus carries it as
// "X-Nexus-SDK: go/<Version>". The release commit sets it; CI refuses a tag or a
// CHANGELOG entry that disagrees with it.
const Version = "0.21.0"
