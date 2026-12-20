/**
 * Copyright (C) 2014-2016 Open Whisper Systems
 *
 * Licensed according to the LICENSE file in this repository.
 */

package org.signal.network.config;

import java.io.InputStream;

/**
 * A class that represents a Java {@link java.security.KeyStore} and
 * its associated password.
 */
public interface TrustStore {
  public InputStream getKeyStoreInputStream();
  public String getKeyStorePassword();

  /**
   * When true, TLS verification also trusts the platform's system CA store in addition to the
   * bundled BKS key store. Kept false by default so production builds only trust Signal's store.
   */
  default boolean useSystemTrustStore() {
    return false;
  }
}

