package org.thoughtcrime.securesms.push;

import android.content.Context;

import org.signal.network.config.TrustStore;
import org.thoughtcrime.securesms.BuildConfig;
import org.thoughtcrime.securesms.R;

import java.io.InputStream;

public class SignalServiceTrustStore implements TrustStore {

  private final Context context;

  public SignalServiceTrustStore(Context context) {
    this.context = context.getApplicationContext();
  }

  @Override
  public InputStream getKeyStoreInputStream() {
    return context.getResources().openRawResource(R.raw.whisper);
  }

  @Override
  public String getKeyStorePassword() {
    return "whisper";
  }

  @Override
  public boolean useSystemTrustStore() {
    return BuildConfig.USE_SELF_HOSTED_SERVER;
  }
}
