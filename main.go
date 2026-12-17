// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0
//
// When HYDRA_KMS_KEY_ARNS and/or HYDRA_KMS_ACCESS_TOKEN_KEY_ARNS are set
// (comma-separated AWS KMS key ARNs/IDs/aliases), hydra.openid.id-token and
// hydra.jwt.access-token are served and signed via AWS KMS instead of Postgres.
// HYDRA_KMS_PUBLISH_ONLY=true publishes the KMS public keys while Postgres
// keeps signing, so verifiers can cache them before the cutover.

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/ory/hydra/v2/cmd"
	"github.com/ory/hydra/v2/driver"
	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/jwk"
	"github.com/ory/hydra/v2/kmsjwk"
	"github.com/ory/hydra/v2/persistence/sql"
	"github.com/ory/hydra/v2/x"
	"github.com/ory/x/cmdx"
	"github.com/ory/x/profilex"
)

var errKMSManagedKey = &fosite.RFC6749Error{
	CodeField:        http.StatusBadRequest,
	ErrorField:       http.StatusText(http.StatusBadRequest),
	DescriptionField: "Cannot mutate KMS-managed key set",
}

func main() {
	defer profilex.Profile().Stop()

	keySets := make(map[string][]string)
	if raw := strings.TrimSpace(os.Getenv("HYDRA_KMS_KEY_ARNS")); raw != "" {
		keySets[x.OpenIDConnectKeyName] = strings.Split(raw, ",")
	}
	if raw := strings.TrimSpace(os.Getenv("HYDRA_KMS_ACCESS_TOKEN_KEY_ARNS")); raw != "" {
		keySets[x.OAuth2JWTKeyName] = strings.Split(raw, ",")
	}

	publishOnlyVal := strings.TrimSpace(os.Getenv("HYDRA_KMS_PUBLISH_ONLY"))
	publishOnly := strings.EqualFold(publishOnlyVal, "true") || publishOnlyVal == "1"

	var opts []driver.OptionsModifier
	if len(keySets) > 0 {
		opts = append(opts, driver.WithRegistryModifiers(
			driver.RegistryWithKeyManager(func(r *driver.RegistrySQL) (jwk.Manager, error) {
				cfg, err := awsconfig.LoadDefaultConfig(context.Background())
				if err != nil {
					return nil, fmt.Errorf("load AWS config for Hydra KMS signer: %w", err)
				}
				sqlMgr := &sql.JWKPersister{D: r}
				mgr, err := kmsjwk.NewManager(kms.NewFromConfig(cfg), keySets, sqlMgr, kmsjwk.Options{
					IsNotFound:    func(err error) bool { return errors.Is(err, x.ErrNotFound) },
					ManagedKeyErr: errKMSManagedKey,
					NotFoundErr:   x.ErrNotFound,
					PublishOnly:   publishOnly,
				})
				if err != nil {
					return nil, err
				}
				if len(os.Args) > 1 && os.Args[1] == "serve" {
					warmCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					kids, err := mgr.Warm(warmCtx)
					if err != nil {
						return nil, fmt.Errorf("warm Hydra KMS JWK manager: %w", err)
					}
					r.Logger().WithField("publish_only", publishOnly).WithField("kms_kids", kids).Info("Hydra KMS JWK manager initialized")
				}
				return mgr, nil
			}),
		))
	}

	c := cmd.NewRootCmd(opts...)
	if err := c.Execute(); err != nil {
		if !errors.Is(err, cmdx.ErrNoPrintButFail) {
			_, _ = fmt.Fprintln(c.ErrOrStderr(), err)
		}
		os.Exit(1)
	}
}
