resource "aws_s3_bucket" "exports" {
  bucket = "cloudfence-demo-exports"
  acl    = "public-read"
}

resource "aws_s3_bucket_policy" "exports" {
  bucket = aws_s3_bucket.exports.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = "*"
      Action = "s3:GetObject"
      Resource = "${aws_s3_bucket.exports.arn}/*"
    }]
  })
}
