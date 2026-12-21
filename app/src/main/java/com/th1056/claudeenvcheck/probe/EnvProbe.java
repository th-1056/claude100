package com.th1056.claudeenvcheck.probe;

import android.content.Context;
import com.th1056.claudeenvcheck.core.ProbeItem;
import java.util.List;

public interface EnvProbe {
    List<ProbeItem> run(Context context, ProbeContext shared);
}
