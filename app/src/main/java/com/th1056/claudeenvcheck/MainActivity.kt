package com.th1056.claudeenvcheck

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import com.th1056.claudeenvcheck.ui.ClaudeEnvCheckApp
import com.th1056.claudeenvcheck.ui.ClaudeEnvCheckTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            var dynamicColor by rememberSaveable { mutableStateOf(false) }
            ClaudeEnvCheckTheme(dynamicColor = dynamicColor) {
                ClaudeEnvCheckApp(
                    dynamicColor = dynamicColor,
                    onToggleDynamicColor = { dynamicColor = it }
                )
            }
        }
    }
}
