package com.th1056.claude100

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import com.th1056.claude100.ui.Claude100App
import com.th1056.claude100.ui.Claude100Theme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            var dynamicColor by rememberSaveable { mutableStateOf(false) }
            Claude100Theme(dynamicColor = dynamicColor) {
                Claude100App(
                    dynamicColor = dynamicColor,
                    onToggleDynamicColor = { dynamicColor = it }
                )
            }
        }
    }
}
