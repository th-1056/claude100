package com.th1056.claude100.probe;

import android.content.Context;
import com.th1056.claude100.core.ProbeItem;
import java.util.List;

public interface EnvProbe {
    List<ProbeItem> run(Context context, ProbeContext shared);
}
