package com.wifiguard.presentation.components

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.FloatingActionButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.wifiguard.core.model.CapabilityStatus
import com.wifiguard.core.model.EnforcementScope
import com.wifiguard.core.model.EventSeverity
import com.wifiguard.core.model.GatewayCapabilityMatrix
import com.wifiguard.core.model.SecurityEvent
import com.wifiguard.core.model.TrafficSample
import com.wifiguard.core.util.Formatters
import com.wifiguard.presentation.R
import com.wifiguard.presentation.theme.TouchFlowRadius
import com.wifiguard.presentation.theme.TouchFlowSpacing
import com.wifiguard.presentation.theme.WifiGuardColors

@Composable
fun WifiGuardLogo(
    size: Dp = 44.dp,
    modifier: Modifier = Modifier
) {
    val shape = RoundedCornerShape(TouchFlowRadius.Medium)
    Image(
        painter = painterResource(id = R.drawable.wifiguard_logo),
        contentDescription = "WiFi Guard Logo",
        contentScale = ContentScale.Crop,
        modifier = modifier
            .size(size)
            .clip(shape)
            .border(1.dp, WifiGuardColors.BorderSubtle, shape)
    )
}

@Composable
fun SettingsActionIcon(
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier.size(44.dp),
        shape = CircleShape,
        color = WifiGuardColors.BgSecondaryButton
    ) {
        IconButton(onClick = onClick) {
            Icon(
                imageVector = Icons.Outlined.Settings,
                contentDescription = "Settings",
                tint = WifiGuardColors.TextPrimary
            )
        }
    }
}

/**
 * TouchFlow card: #F9FAFB default surface or #FFFFFF elevated surface, 16dp rounded corners,
 * 18dp inner padding, and gentle resting shadow (never heavy).
 */
@Composable
fun CyberCard(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    elevated: Boolean = false,
    borderColor: Color? = null,
    containerColor: Color = if (elevated) WifiGuardColors.BgCardElevated else WifiGuardColors.BgCard,
    content: @Composable ColumnScope.() -> Unit
) {
    val shape = RoundedCornerShape(TouchFlowRadius.Large)
    val elevation = CardDefaults.cardElevation(
        defaultElevation = if (elevated) 4.dp else 1.dp,
        pressedElevation = if (onClick != null) 2.dp else 1.dp
    )
    val border = borderColor?.let { BorderStroke(1.dp, it) }

    if (onClick != null) {
        Card(
            onClick = onClick,
            modifier = modifier,
            shape = shape,
            colors = CardDefaults.cardColors(containerColor = containerColor),
            elevation = elevation,
            border = border
        ) {
            Column(modifier = Modifier.padding(TouchFlowSpacing.Md), content = content)
        }
    } else {
        Card(
            modifier = modifier,
            shape = shape,
            colors = CardDefaults.cardColors(containerColor = containerColor),
            elevation = elevation,
            border = border
        ) {
            Column(modifier = Modifier.padding(TouchFlowSpacing.Md), content = content)
        }
    }
}

@Composable
fun TouchFlowPrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    icon: ImageVector? = null,
    isLoading: Boolean = false,
    minHeight: Dp = 48.dp
) {
    Button(
        onClick = onClick,
        enabled = enabled && !isLoading,
        modifier = modifier
            .defaultMinSize(minHeight = minHeight)
            .alpha(if (enabled) 1f else 0.4f),
        shape = RoundedCornerShape(TouchFlowRadius.Medium),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = WifiGuardColors.CyanPrimary,
            contentColor = Color.White,
            disabledContainerColor = WifiGuardColors.CyanPrimary,
            disabledContentColor = Color.White
        )
    ) {
        if (isLoading) {
            CircularProgressIndicator(
                modifier = Modifier.size(16.dp),
                strokeWidth = 2.dp,
                color = Color.White
            )
            Spacer(Modifier.width(8.dp))
        } else if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
        }
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun TouchFlowSecondaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    icon: ImageVector? = null,
    minHeight: Dp = 44.dp
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .defaultMinSize(minHeight = minHeight)
            .alpha(if (enabled) 1f else 0.4f),
        shape = RoundedCornerShape(TouchFlowRadius.Medium),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
        elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp, 0.dp, 0.dp, 0.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = WifiGuardColors.BgSecondaryButton,
            contentColor = WifiGuardColors.CyanPrimary,
            disabledContainerColor = WifiGuardColors.BgSecondaryButton,
            disabledContentColor = WifiGuardColors.TextMuted
        )
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(17.dp))
            Spacer(Modifier.width(6.dp))
        }
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun TouchFlowDestructiveButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    minHeight: Dp = 48.dp
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .defaultMinSize(minHeight = minHeight)
            .alpha(if (enabled) 1f else 0.4f),
        shape = RoundedCornerShape(TouchFlowRadius.Medium),
        contentPadding = PaddingValues(horizontal = 18.dp, vertical = 10.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = WifiGuardColors.RoseAlert,
            contentColor = Color.White,
            disabledContainerColor = WifiGuardColors.RoseAlert,
            disabledContentColor = Color.White
        )
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun TouchFlowFab(
    onClick: () -> Unit,
    icon: ImageVector,
    contentDescription: String,
    modifier: Modifier = Modifier,
    isLoading: Boolean = false
) {
    FloatingActionButton(
        onClick = { if (!isLoading) onClick() },
        modifier = modifier.size(56.dp),
        shape = CircleShape,
        containerColor = WifiGuardColors.CyanPrimary,
        contentColor = Color.White,
        elevation = FloatingActionButtonDefaults.elevation(defaultElevation = 6.dp)
    ) {
        if (isLoading) {
            CircularProgressIndicator(
                modifier = Modifier.size(22.dp),
                strokeWidth = 2.5.dp,
                color = Color.White
            )
        } else {
            Icon(icon, contentDescription = contentDescription)
        }
    }
}

@Composable
fun TouchFlowSearchField(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = 48.dp),
        singleLine = true,
        shape = RoundedCornerShape(TouchFlowRadius.Medium),
        leadingIcon = {
            Icon(
                Icons.Outlined.Search,
                contentDescription = null,
                tint = WifiGuardColors.TextMuted
            )
        },
        placeholder = {
            Text(
                text = placeholder,
                style = MaterialTheme.typography.bodyMedium,
                color = WifiGuardColors.TextMuted,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        },
        colors = OutlinedTextFieldDefaults.colors(
            focusedContainerColor = WifiGuardColors.BgCardElevated,
            unfocusedContainerColor = WifiGuardColors.BgSurface,
            focusedBorderColor = WifiGuardColors.CyanPrimary,
            unfocusedBorderColor = WifiGuardColors.BorderSubtle,
            focusedTextColor = WifiGuardColors.TextPrimary,
            unfocusedTextColor = WifiGuardColors.TextPrimary
        )
    )
}

@Composable
fun StatusPill(
    label: String,
    color: Color,
    textColor: Color = color,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier,
        color = color.copy(alpha = 0.14f),
        shape = RoundedCornerShape(TouchFlowRadius.Small)
    ) {
        Text(
            text = label,
            color = textColor,
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun ScopeBadge(scope: EnforcementScope, modifier: Modifier = Modifier) {
    val (bgColor, fgColor) = when (scope) {
        EnforcementScope.GATEWAY_ENFORCED -> WifiGuardColors.EmeraldSafe to WifiGuardColors.EmeraldText
        EnforcementScope.LOCAL_DEVICE_VPN -> WifiGuardColors.CyanPrimary to WifiGuardColors.PrimaryPressed
        EnforcementScope.LOCAL_RECORD_ONLY -> WifiGuardColors.AmberWarn to WifiGuardColors.AmberText
    }
    StatusPill(label = scope.label, color = bgColor, textColor = fgColor, modifier = modifier)
}

@Composable
fun SectionHeader(
    title: String,
    subtitle: String? = null,
    trailing: (@Composable () -> Unit)? = null
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = WifiGuardColors.TextPrimary
            )
            if (subtitle != null) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = WifiGuardColors.TextSecondary
                )
            }
        }
        trailing?.invoke()
    }
}

@Composable
fun MetricKpiCard(
    title: String,
    value: String,
    accent: Color,
    icon: ImageVector,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    onClick: (() -> Unit)? = null
) {
    CyberCard(
        modifier = modifier,
        onClick = onClick,
        elevated = true
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodySmall,
                color = WifiGuardColors.TextSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Spacer(Modifier.width(6.dp))
            Box(
                modifier = Modifier
                    .size(28.dp)
                    .clip(CircleShape)
                    .background(accent.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = title,
                    tint = accent,
                    modifier = Modifier.size(16.dp)
                )
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.headlineMedium,
            color = WifiGuardColors.TextPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        if (subtitle != null) {
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelMedium,
                color = WifiGuardColors.TextMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
fun UnsupportedFeatureBanner(
    title: String,
    message: String,
    modifier: Modifier = Modifier,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null
) {
    CyberCard(
        modifier = modifier.fillMaxWidth(),
        containerColor = Color(0xFFFFFBEB),
        borderColor = WifiGuardColors.AmberWarn.copy(alpha = 0.45f)
    ) {
        Row(verticalAlignment = Alignment.Top) {
            Icon(
                imageVector = Icons.Outlined.WarningAmber,
                contentDescription = null,
                tint = WifiGuardColors.AmberText,
                modifier = Modifier.size(20.dp)
            )
            Spacer(modifier = Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    color = WifiGuardColors.AmberText
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodySmall,
                    color = WifiGuardColors.TextSecondary
                )
                if (actionLabel != null && onAction != null) {
                    Spacer(modifier = Modifier.height(8.dp))
                    TouchFlowSecondaryButton(
                        text = actionLabel,
                        onClick = onAction,
                        minHeight = 40.dp
                    )
                }
            }
        }
    }
}

@Composable
fun CapabilityMatrixCard(
    matrix: GatewayCapabilityMatrix,
    modifier: Modifier = Modifier
) {
    CyberCard(modifier = modifier.fillMaxWidth(), elevated = true) {
        Column {
            Text(
                text = "Gateway Capability Matrix",
                style = MaterialTheme.typography.titleMedium,
                color = WifiGuardColors.TextPrimary
            )
            Text(
                text = "${matrix.providerName}${matrix.gatewayIp?.let { " • $it" } ?: ""}",
                style = MaterialTheme.typography.bodySmall,
                color = WifiGuardColors.TextSecondary
            )
        }
        Spacer(modifier = Modifier.height(12.dp))
        matrix.entries.forEachIndexed { idx, entry ->
            val (bgColor, fgColor, statusIcon, statusLabel) = when (entry.status) {
                CapabilityStatus.SUPPORTED ->
                    Quad(WifiGuardColors.EmeraldSafe, WifiGuardColors.EmeraldText, Icons.Outlined.CheckCircle, "Supported")
                CapabilityStatus.UNSUPPORTED ->
                    Quad(WifiGuardColors.TextMuted, WifiGuardColors.TextMuted, Icons.Outlined.ErrorOutline, "Unsupported")
                CapabilityStatus.REQUIRES_AUTH ->
                    Quad(WifiGuardColors.AmberWarn, WifiGuardColors.AmberText, Icons.Outlined.Lock, "Auth Req.")
                CapabilityStatus.UNKNOWN ->
                    Quad(WifiGuardColors.TextSecondary, WifiGuardColors.TextSecondary, Icons.Outlined.Info, "Unknown")
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 10.dp),
                verticalAlignment = Alignment.Top
            ) {
                Icon(
                    imageVector = statusIcon,
                    contentDescription = statusLabel,
                    tint = fgColor,
                    modifier = Modifier
                        .padding(top = 2.dp)
                        .size(18.dp)
                )
                Spacer(modifier = Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = entry.capability.label,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = WifiGuardColors.TextPrimary
                    )
                    Text(
                        text = entry.detail,
                        style = MaterialTheme.typography.bodySmall,
                        color = WifiGuardColors.TextSecondary
                    )
                }
                Spacer(modifier = Modifier.width(8.dp))
                StatusPill(label = statusLabel, color = bgColor, textColor = fgColor)
            }
            if (idx < matrix.entries.lastIndex) {
                HorizontalDivider(color = WifiGuardColors.DividerLight)
            }
        }
    }
}

private data class Quad<A, B, C, D>(val a: A, val b: B, val c: C, val d: D)

@Composable
fun LiveTrafficChart(
    samples: List<TrafficSample>,
    modifier: Modifier = Modifier
) {
    CyberCard(modifier = modifier.fillMaxWidth(), elevated = true) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Throughput History",
                style = MaterialTheme.typography.titleMedium,
                color = WifiGuardColors.TextPrimary
            )
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                LegendDot("Inbound", WifiGuardColors.CyanPrimary)
                LegendDot("Outbound", WifiGuardColors.CoralAccent)
            }
        }
        Spacer(modifier = Modifier.height(12.dp))

        if (samples.size < 2) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(120.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "Collecting live traffic samples...",
                    style = MaterialTheme.typography.bodySmall,
                    color = WifiGuardColors.TextMuted
                )
            }
        } else {
            val maxRate = samples.maxOf { maxOf(it.inboundBytesPerSec, it.outboundBytesPerSec) }
                .coerceAtLeast(1024L)
            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(145.dp)
            ) {
                val w = size.width
                val h = size.height
                val gridLines = 3
                for (i in 0..gridLines) {
                    val y = h * (i.toFloat() / gridLines)
                    drawLine(
                        color = WifiGuardColors.BorderSubtle,
                        start = Offset(0f, y),
                        end = Offset(w, y),
                        strokeWidth = 1f
                    )
                }

                val inPath = Path()
                val outPath = Path()
                samples.forEachIndexed { idx, s ->
                    val x = (idx.toFloat() / (samples.size - 1).coerceAtLeast(1)) * w
                    val yIn = h - ((s.inboundBytesPerSec.toFloat() / maxRate) * (h * 0.9f)) - (h * 0.05f)
                    val yOut = h - ((s.outboundBytesPerSec.toFloat() / maxRate) * (h * 0.9f)) - (h * 0.05f)
                    if (idx == 0) {
                        inPath.moveTo(x, yIn)
                        outPath.moveTo(x, yOut)
                    } else {
                        inPath.lineTo(x, yIn)
                        outPath.lineTo(x, yOut)
                    }
                }
                drawPath(
                    path = inPath,
                    color = WifiGuardColors.CyanPrimary,
                    style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round)
                )
                drawPath(
                    path = outPath,
                    color = WifiGuardColors.CoralAccent,
                    style = Stroke(width = 2.5.dp.toPx(), cap = StrokeCap.Round)
                )
            }
            Spacer(modifier = Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "Peak Scale: ${Formatters.formatBytesPerSec(maxRate)}",
                    style = MaterialTheme.typography.labelMedium,
                    color = WifiGuardColors.TextMuted
                )
                Text(
                    text = "${samples.size} samples",
                    style = MaterialTheme.typography.labelMedium,
                    color = WifiGuardColors.TextMuted
                )
            }
        }
    }
}

@Composable
private fun LegendDot(label: String, color: Color) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
        Spacer(modifier = Modifier.width(6.dp))
        Text(text = label, style = MaterialTheme.typography.labelMedium, color = WifiGuardColors.TextSecondary)
    }
}

@Composable
fun SecurityEventRow(event: SecurityEvent, nowMs: Long) {
    val color = when (event.severity) {
        EventSeverity.CRITICAL -> WifiGuardColors.RoseAlert
        EventSeverity.WARNING -> WifiGuardColors.AmberWarn
        EventSeverity.INFO -> WifiGuardColors.CyanPrimary
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 10.dp),
        verticalAlignment = Alignment.Top
    ) {
        Box(
            modifier = Modifier
                .padding(top = 6.dp)
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
        Spacer(modifier = Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = event.title,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = WifiGuardColors.TextPrimary,
                    modifier = Modifier.weight(1f)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = Formatters.formatRelativeTime(event.timestampEpochMs, nowMs),
                    style = MaterialTheme.typography.labelMedium,
                    color = WifiGuardColors.TextMuted
                )
            }
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = event.description,
                style = MaterialTheme.typography.bodySmall,
                color = WifiGuardColors.TextSecondary
            )
        }
    }
}

@Composable
fun ConfirmationDialog(
    title: String,
    message: String,
    confirmLabel: String,
    isDestructive: Boolean = true,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    val haptics = LocalHapticFeedback.current
    AlertDialog(
        onDismissRequest = onDismiss,
        shape = RoundedCornerShape(TouchFlowRadius.XLarge),
        containerColor = WifiGuardColors.BgCardElevated,
        title = {
            Text(text = title, style = MaterialTheme.typography.titleLarge, color = WifiGuardColors.TextPrimary)
        },
        text = {
            Text(text = message, style = MaterialTheme.typography.bodyMedium, color = WifiGuardColors.TextSecondary)
        },
        confirmButton = {
            Button(
                onClick = {
                    if (isDestructive) {
                        haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                    }
                    onConfirm()
                },
                shape = RoundedCornerShape(TouchFlowRadius.Medium),
                modifier = Modifier.defaultMinSize(minHeight = 44.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (isDestructive) WifiGuardColors.RoseAlert else WifiGuardColors.CyanPrimary,
                    contentColor = Color.White
                )
            ) {
                Text(confirmLabel, maxLines = 1, softWrap = false)
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.defaultMinSize(minHeight = 44.dp)
            ) {
                Text("Cancel", color = WifiGuardColors.TextSecondary, maxLines = 1, softWrap = false)
            }
        }
    )
}

fun openRouterAdminUrl(context: Context, gatewayIp: String?) {
    val host = gatewayIp?.trim()?.takeIf { it.isNotEmpty() } ?: "192.168.1.1"
    val url = if (host.startsWith("http://") || host.startsWith("https://")) host else "http://$host"
    try {
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
    } catch (_: Throwable) {
    }
}

/**
 * Replaces false-positive control buttons when the connected router does not support
 * whole-Wi-Fi API control, directing users cleanly to their router's admin URL or Gateway Setup.
 */
@Composable
fun RouterControlUnavailableCard(
    gatewayIp: String?,
    isProbing: Boolean,
    detectedProviders: List<String>,
    featureSummary: String,
    onOpenGatewaySettings: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val resolvedIp = gatewayIp?.takeIf { it.isNotBlank() } ?: "192.168.1.1"

    when {
        isProbing -> {
            CyberCard(
                modifier = modifier.fillMaxWidth(),
                containerColor = WifiGuardColors.PrimarySoftBg,
                borderColor = WifiGuardColors.CyanPrimary.copy(alpha = 0.25f)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = WifiGuardColors.CyanPrimary
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = "Checking router ($resolvedIp) for compatible control APIs...",
                        style = MaterialTheme.typography.bodySmall,
                        color = WifiGuardColors.TextPrimary
                    )
                }
            }
        }
        detectedProviders.isNotEmpty() -> {
            CyberCard(
                modifier = modifier.fillMaxWidth(),
                containerColor = WifiGuardColors.PrimarySoftBg,
                borderColor = WifiGuardColors.CyanPrimary.copy(alpha = 0.35f)
            ) {
                Row(verticalAlignment = Alignment.Top) {
                    Icon(Icons.Outlined.Router, contentDescription = null, tint = WifiGuardColors.CyanPrimary)
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Compatible Gateway Detected",
                            style = MaterialTheme.typography.titleSmall,
                            color = WifiGuardColors.TextPrimary
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = "Found ${detectedProviders.joinToString()} on $resolvedIp. Sign in under Settings to unlock $featureSummary from WiFi Guard.",
                            style = MaterialTheme.typography.bodySmall,
                            color = WifiGuardColors.TextSecondary
                        )
                        Spacer(Modifier.height(10.dp))
                        TouchFlowPrimaryButton(
                            text = "Connect Gateway",
                            onClick = onOpenGatewaySettings,
                            modifier = Modifier.fillMaxWidth(),
                            minHeight = 44.dp
                        )
                    }
                }
            }
        }
        else -> {
            CyberCard(
                modifier = modifier.fillMaxWidth(),
                containerColor = Color(0xFFFFFBEB),
                borderColor = WifiGuardColors.AmberWarn.copy(alpha = 0.45f)
            ) {
                Row(verticalAlignment = Alignment.Top) {
                    Icon(Icons.Outlined.Router, contentDescription = null, tint = WifiGuardColors.AmberText)
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Manage Directly via Router URL",
                            style = MaterialTheme.typography.titleSmall,
                            color = WifiGuardColors.AmberText
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "Your router ($resolvedIp) does not expose a compatible control API, so $featureSummary cannot be enforced from this app. Open your router admin URL to manage devices directly.",
                            style = MaterialTheme.typography.bodySmall,
                            color = WifiGuardColors.TextSecondary
                        )
                        Spacer(Modifier.height(10.dp))
                        TouchFlowPrimaryButton(
                            text = "Open Router Admin ($resolvedIp)",
                            icon = Icons.AutoMirrored.Outlined.OpenInNew,
                            onClick = { openRouterAdminUrl(context, resolvedIp) },
                            modifier = Modifier.fillMaxWidth(),
                            minHeight = 44.dp
                        )
                        Spacer(Modifier.height(6.dp))
                        TouchFlowSecondaryButton(
                            text = "Gateway Adapter Setup",
                            onClick = onOpenGatewaySettings,
                            modifier = Modifier.fillMaxWidth(),
                            minHeight = 42.dp
                        )
                    }
                }
            }
        }
    }
}
